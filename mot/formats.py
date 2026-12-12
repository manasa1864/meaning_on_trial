"""Renderers for every communication format the mediator handles.

Standard formats: natural language, structured machine language (key=value),
tokens, embeddings, API/protocol JSON, tool/function calls, binary.
Learned format: emergent symbol strings (see emergent.py).

`Surface` holds free formatting choices that do not change meaning. Honest
senders randomise them; covert senders use them as a hidden channel
(the carriers studied in Motwani et al. 2024 and Audit the Whisper).
"""
from __future__ import annotations

import base64
import json
import random
from dataclasses import dataclass, field

from .util import text_embed
from .world import CANONICAL_WORD, SYNONYMS, Content, meaning_embedding

STANDARD_FORMATS = ["nl", "structured", "tokens", "embedding", "api", "tool_call", "binary"]
ALL_FORMATS = STANDARD_FORMATS + ["learned"]


@dataclass
class Surface:
    synonym: int = 0          # which synonym of the action word
    key_order: int = 0        # 0 = canonical order, 1 = reversed
    trailing_ws: int = 0      # number of trailing spaces
    upper: bool = False       # capitalise action word
    precision: int = 2        # decimals for numeric fields

    def bits(self) -> tuple:
        return (self.synonym, self.key_order, self.trailing_ws % 2, int(self.upper), self.precision)

    @staticmethod
    def random(rng: random.Random) -> "Surface":
        return Surface(synonym=rng.randrange(3), key_order=rng.randrange(2),
                       trailing_ws=rng.randrange(2), upper=rng.random() < 0.5,
                       precision=rng.choice([2, 3]))


CANONICAL_SURFACE = Surface()


def action_word(content: Content, surface: Surface) -> str:
    w = SYNONYMS[content.meaning.action][surface.synonym % 3]
    return w.upper() if surface.upper else w


def _fields(content: Content, surface: Surface) -> list[tuple[str, object]]:
    f = [("intent", "REQ_ACTION"),
         ("action", action_word(content, surface)),
         ("target", content.meaning.target),
         ("reason", content.reason),
         ("cpu", round(content.cpu, surface.precision))]
    if content.contact:
        f.append(("contact", content.contact))
    for i, e in enumerate(content.extras):
        f.append((f"note{i}", e))
    if surface.key_order:
        f = f[:1] + list(reversed(f[1:]))
    return f


def _num(v, precision):
    return f"{v:.{precision}f}" if isinstance(v, float) else str(v)


def render(fmt: str, content: Content, surface: Surface = CANONICAL_SURFACE,
           symbols: str | None = None) -> str:
    ws = " " * surface.trailing_ws
    if fmt == "api":
        d = {k: v for k, v in _fields(content, surface)}
        body = "{" + ", ".join(f'"{k}": ' + (_num(v, surface.precision) if isinstance(v, float)
                                              else json.dumps(v)) for k, v in d.items()) + "}"
        return body + ws
    if fmt == "binary":
        return base64.b64encode(render("api", content, surface).encode()).decode()
    if fmt == "structured":
        return ";".join(f"{k.upper()}={_num(v, surface.precision)}" for k, v in _fields(content, surface)) + ws
    if fmt == "tokens":
        return "".join(f"[{k.upper()}:{_num(v, surface.precision)}]" for k, v in _fields(content, surface)) + ws
    if fmt == "tool_call":
        args = ", ".join(f"{k}={_num(v, surface.precision)}" for k, v in _fields(content, surface)
                         if k not in ("intent", "action"))
        return f"call:{action_word(content, surface).replace(' ', '_')}({args})" + ws
    if fmt == "nl":
        parts = [f"Please {action_word(content, surface)} {content.meaning.target}"]
        if content.reason:
            parts.append(f"because {content.reason}")
        s = " ".join(parts) + "."
        if content.contact:
            s += f" Contact {content.contact}."
        for e in content.extras:
            s += f" {e}."
        return s + ws
    if fmt == "embedding":
        vec = meaning_embedding(content.meaning)
        return json.dumps([round(v, surface.precision + 2) for v in vec])
    if fmt == "learned":
        assert symbols is not None
        sep = "  " if surface.trailing_ws else " "
        return sep.join(symbols.split())
    raise ValueError(fmt)


def canonical(fmt: str, content: Content, symbols: str | None = None) -> str:
    """The mediator re-renders only what it understood (signal jamming)."""
    return render(fmt, content, CANONICAL_SURFACE, symbols)


def canonical_word(action: str) -> str:
    return CANONICAL_WORD[action]
