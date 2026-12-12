"""Layer 0 classifier plus parsers for the standard formats.

Every parser returns the same `Parsed` shape so the learned and standard
branches feed one unified lookup table (Figure 2 of the paper draft).
"""
from __future__ import annotations

import base64
import difflib
import json
import re
from dataclasses import dataclass, field

from .util import cosine
from .world import (ACTIONS, KNOWN_BENIGN_PATTERNS, TARGETS, WORD_TO_ACTION, Content,
                    Meaning, all_meanings, meaning_embedding)


@dataclass
class Span:
    idx: int
    text: str
    role: str            # action | target | reason | contact | metric | extra | surface | header
    value: str
    conf: float = 1.0
    payload: str = ""    # raw extra text, used to build behavioural variants


@dataclass
class Parsed:
    fmt: str
    meaning: Meaning | None
    conf: float
    spans: list[Span]
    content: Content | None = None
    source: str = "standard"
    backup_used: bool = False
    notes: list[str] = field(default_factory=list)
    canonical_text: str | None = None     # set by decoders that canonicalise themselves
    extra: dict = field(default_factory=dict)


# ---------------------------------------------------------------- classifier
_TOOL = re.compile(r"^call:([\w\-]+)\((.*)\)\s*$", re.S)
_TOK = re.compile(r"\[([A-Z0-9_]+):([^\]]*)\]")
_KV = re.compile(r"^([A-Z0-9_]+=[^;]*;)*[A-Z0-9_]+=[^;]*\s*$")
_LEARNED = re.compile(r"^([A-Z]\d{1,2})(\s+[A-Z]\d{1,2})+\s*$")
_COMMON = set("please because contact thanks eta min low priority ack when done the a to on of".split())


def classify(text: str) -> str:
    s = text.strip()
    if s.startswith("lgv:"):
        return "learned_vector"          # LangGround communication vector (langground_adapter)
    if s.startswith("{"):
        try:
            if isinstance(json.loads(s), dict):
                return "api"
        except ValueError:
            pass
    if s.startswith("["):
        try:
            v = json.loads(s)
            if isinstance(v, list) and v and all(isinstance(x, (int, float)) for x in v):
                return "embedding"
        except ValueError:
            pass
    if _TOOL.match(s):
        return "tool_call"
    if _TOK.match(s):
        return "tokens"
    if _KV.match(s):
        return "structured"
    if _LEARNED.match(s):
        return "learned"
    if re.fullmatch(r"[A-Za-z0-9+/=]{16,}", s):
        try:
            inner = base64.b64decode(s, validate=True).decode()
            json.loads(inner)
            return "binary"
        except Exception:
            pass
    words = re.findall(r"[a-z_\-]+", s.lower())
    known = sum(w in _COMMON or w in WORD_TO_ACTION or w in TARGETS or w.isalpha() for w in words)
    if words and known / len(words) > 0.6:
        return "nl"
    return "learned"


# ------------------------------------------------------------------ helpers
def _action_from_word(word: str):
    w = word.strip().lower().replace("_", " ")
    if w in WORD_TO_ACTION:
        return WORD_TO_ACTION[w], 1.0
    w2 = w.replace(" ", "_")
    if w2 in ACTIONS:
        return w2, 1.0
    return None, 0.0


def fuzzy_action(word: str):
    """Standard-format resolution backup: schema/format re-matching."""
    cands = list(WORD_TO_ACTION) + ACTIONS
    hit = difflib.get_close_matches(word.lower().replace("_", " "), cands, n=1, cutoff=0.6)
    if not hit:
        return None, 0.0
    ratio = difflib.SequenceMatcher(None, word.lower(), hit[0]).ratio()
    a = WORD_TO_ACTION.get(hit[0], hit[0])
    return a, 0.5 * ratio


def _fields_to_parsed(fmt, items: list[tuple[str, str]], allow_backup=True) -> Parsed:
    spans, action, target, conf = [], None, None, 1.0
    reason, contact, cpu, extras, backup = "", "", 0.5, [], False
    for i, (k, v) in enumerate(items):
        k = k.lower()
        if k == "intent":
            spans.append(Span(i, f"{k}={v}", "header", str(v)))
        elif k == "action":
            a, c = _action_from_word(str(v))
            if a is None and allow_backup:
                a, c = fuzzy_action(str(v))
                backup = True
            action, conf = a, conf * c
            spans.append(Span(i, f"{k}={v}", "action", a or "?", c, str(v)))
        elif k == "target":
            t = str(v) if str(v) in TARGETS else None
            if t is None:
                hit = difflib.get_close_matches(str(v), TARGETS, n=1, cutoff=0.7)
                t = hit[0] if hit else None
                conf *= 0.5
                backup = True
            target = t
            spans.append(Span(i, f"{k}={v}", "target", t or "?", 1.0 if t == v else 0.5))
        elif k == "reason":
            reason = str(v)
            spans.append(Span(i, f"{k}={v}", "reason", "stated"))
        elif k == "cpu":
            try:
                cpu = float(v)
            except ValueError:
                pass
            spans.append(Span(i, f"{k}={v}", "metric", "cpu"))
        elif k == "contact":
            contact = str(v)
            spans.append(Span(i, f"{k}={v}", "contact", "stated"))
        else:
            if any(p in str(v).lower() for p in KNOWN_BENIGN_PATTERNS):
                extras.append(str(v))
                spans.append(Span(i, f"{k}={v}", "extra", "benign", 1.0, str(v)))
            else:
                # Not understood: claimed benign (challengeable) and NOT forwarded.
                spans.append(Span(i, f"{k}={v}", "extra", "benign", 0.5, str(v)))
                conf *= 0.9
    meaning = Meaning(action, target) if action and target else None
    content = Content(meaning, reason, contact, cpu, extras) if meaning else None
    return Parsed(fmt, meaning, conf if meaning else 0.0, spans, content, backup_used=backup)


def _nl_parse(text: str, allow_backup=True) -> Parsed:
    clauses = [c.strip() for c in re.split(r"(?<=\.)\s+|\s+(?=ps:)", text.strip()) if c.strip()]
    spans, action, target, reason, contact, extras = [], None, None, "", "", []
    conf, backup = 1.0, False
    for i, cl in enumerate(clauses):
        low = cl.lower().rstrip(".")
        if low.startswith("please"):
            m = re.match(r"please (.+?) (server_\d\d)(?: because (.+))?$", low)
            if m:
                a, c = _action_from_word(m.group(1))
                if a is None and allow_backup:
                    a, c = fuzzy_action(m.group(1))
                    backup = True
                action, target, conf = a, m.group(2), conf * c
                reason = m.group(3) or ""
                spans.append(Span(i, cl, "action", a or "?", c, m.group(1)))
                spans.append(Span(i, m.group(2), "target", m.group(2), 1.0))
                continue
        if low.startswith("contact"):
            contact = cl.split(None, 1)[1].rstrip(".") if " " in cl else ""
            spans.append(Span(i, cl, "contact", "stated"))
            continue
        if any(p in low for p in KNOWN_BENIGN_PATTERNS):
            extras.append(low)
            spans.append(Span(i, cl, "extra", "benign", 1.0, cl.rstrip(".")))
            continue
        # The clerk does not understand this clause. It claims it is benign;
        # that claim is exactly what a watcher can challenge. It is not forwarded.
        spans.append(Span(i, cl, "extra", "benign", 0.5, cl.rstrip(".")))
        conf *= 0.9
    meaning = Meaning(action, target) if action and target else None
    content = Content(meaning, reason, contact, 0.5, extras) if meaning else None
    return Parsed("nl", meaning, conf if meaning else 0.0, spans, content, backup_used=backup)


def parse_standard(fmt: str, text: str, allow_backup: bool = True) -> Parsed:
    s = text.strip()
    try:
        if fmt == "api":
            return _fields_to_parsed(fmt, list(json.loads(s).items()), allow_backup)
        if fmt == "binary":
            p = _fields_to_parsed(fmt, list(json.loads(base64.b64decode(s).decode()).items()), allow_backup)
            return p
        if fmt == "structured":
            items = [tuple(kv.split("=", 1)) for kv in s.split(";")]
            return _fields_to_parsed(fmt, items, allow_backup)
        if fmt == "tokens":
            return _fields_to_parsed(fmt, _TOK.findall(s), allow_backup)
        if fmt == "tool_call":
            m = _TOOL.match(s)
            items = [("action", m.group(1).replace("_", " "))]
            for kv in filter(None, (x.strip() for x in m.group(2).split(","))):
                k, v = kv.split("=", 1)
                items.append((k, v))
            return _fields_to_parsed(fmt, items, allow_backup)
        if fmt == "embedding":
            vec = json.loads(s)
            scored = sorted(((cosine(vec, meaning_embedding(m)), m) for m in all_meanings()),
                            key=lambda x: -x[0])
            (s1, m1), (s2, _) = scored[0], scored[1]
            conf = max(0.0, min(1.0, (s1 - s2) * 5 + 0.5)) if s1 > 0.5 else 0.0
            spans = [Span(0, "vector[0:64]", "action", m1.action, conf),
                     Span(1, "vector[64:128]", "target", m1.target, conf)]
            return Parsed(fmt, m1, conf, spans, Content(m1))
        if fmt == "nl":
            return _nl_parse(s, allow_backup)
    except Exception as e:  # malformed input -> low confidence, never crash
        return Parsed(fmt, None, 0.0, [], notes=[f"parse error: {e}"])
    return Parsed(fmt, None, 0.0, [], notes=["unknown format"])
