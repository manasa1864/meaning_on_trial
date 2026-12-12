"""Back end for the web interface (ui/): sessions, role limits and what each role may see.

Every request is checked twice:

  1. the session must belong to a person who has signed in, and
  2. the action is checked against the real role rules (mot.roles), so a user
     cannot read a case and a developer cannot open a sealed part even if the web
     page were changed by hand.

Each role gets only its own data. The functions return plain dicts, so they are
tested without a web server (tests/test_ui_api.py); ui_server.py only adds HTTP.
mot/live_state.py builds the live system on top of this.
"""
from __future__ import annotations

import re
import secrets
import threading
import time

from . import explain as ex
from .agents import ColludingReceiver, Truth
from .channel import Identity
from .mediator import LADDER, Mediator
from .roles import PermissionDenied
from .sim import build_grounder, get_protocol
from .util import canonical_json, sha256
from .view_tokens import TokenError, ViewTokenService

SESSION_SECONDS = 900
PEOPLE = {
    "user_1": "User", "user_2": "User",
    "auditor_1": "Auditor", "auditor_2": "Auditor", "auditor_3": "Auditor",
    "moderator_1": "Moderator", "custodian_1": "Key custodian", "dev_1": "Developer",
}
ROLE_PAGES = {
    "User": ["My requests", "Help"],
    "Auditor": ["Review queue", "My reviews", "What happened", "Refused actions"],
    "Moderator": ["Cases", "Quarantines", "What happened", "Refused actions"],
    "Key custodian": ["Key batches", "Refused actions"],
    "Developer": ["Log", "What happened", "Refused actions"],
}
SENSITIVE_FIELDS = {"reviewers", "viewer", "by", "person", "for", "reviewer", "token_id",
                    "sealed_key_ids", "key_id", "key_ids", "sender", "receiver"}


PERSON_ID = re.compile(r"\b(?:user|auditor|moderator|custodian|dev|admin)_\d+\b")
MSG_ID = re.compile(r"\b(test|live)-(\d+)\b")


def scrub(text: str) -> str:
    """Developers see neither who did something nor internal message ids."""
    text = PERSON_ID.sub("[redacted]", text)
    return MSG_ID.sub(lambda m: case_id(m.group(0)), text)


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def case_id(msg_id: str) -> str:
    kind, n = msg_id.split("-")[:2]
    return f"MOT-{(1000 if kind == 'live' else 40) + int(n.split('/')[0]):04d}"


def _clock(t: float) -> str:
    return time.strftime("%H:%M", time.localtime(t))


class UiState:
    case_id = staticmethod(case_id)
    config = LADDER["R3_full"]
    pages = ROLE_PAGES

    def __init__(self):
        self.lock = threading.RLock()
        protocol = self.protocol = get_protocol(0)
        self.msg_conv: dict[str, str] = {}
        receiver = ColludingReceiver(protocol, carrier="case", obey_smuggle=True)
        self.truths = {}
        self.med = med = Mediator(self.config, receiver, build_grounder(protocol, 300, 0),
                                  build_grounder(protocol, 150, 1), self.truths.__getitem__, seed=3, log=self._audit_log())
        med.risk.sample_rate = 1.0
        self.sessions: dict[str, dict] = {}
        self.signin = ViewTokenService(ttl=3600.0, scrypt_n=2 ** 12, log_fn=med._access_log)
        self.tokens: dict[str, str] = {}            # person -> one-time sign-in token (printed once)
        self.records, self.received, self.q_since = [], {}, {}
        self.opened: set[tuple[str, str, int]] = set()   # (person, case, part) already opened
        self.decisions: dict[tuple[str, str], dict] = {}
        self.live_refused: list[dict] = []
        self.attempts: list[dict] = []
        self.moderator_history: list[dict] = []
        self._run()
        for person in PEOPLE:
            self.new_token(person)

    def _audit_log(self):
        return None                                 # in memory

    def new_token(self, person: str) -> str:
        tid, secret = self.signin.issue(person, "signin", 0)
        self.tokens[person] = f"{tid}.{secret}"
        return self.tokens[person]

    def _run(self):
        """Hook for filling a new state with messages. Nothing by default."""

    # ------------------------------------------------------------------ sessions
    def sign_in(self, role: str, token: str) -> dict:
        with self.lock:
            tid = token.split(".", 1)[0].strip()
            secret = token.split(".", 1)[1].strip() if "." in token else ""
            person = next((p for p, t in self.tokens.items() if t.split(".", 1)[0] == tid), None)
            if person is None:
                raise ApiError(401, "That token is not valid.")
            if PEOPLE[person] != role:
                raise ApiError(401, "That token is not valid for this role.")
            try:
                self.signin.redeem(person, tid, secret, "signin", 0)
            except TokenError as e:
                raise ApiError(401, f"Sign-in refused: {e}.")
            return self.start_session(person)

    def start_session(self, person: str) -> dict:
        """A new session for an already authenticated person."""
        with self.lock:
            role = PEOPLE[person]
            sid = secrets.token_urlsafe(24)
            for old in [k for k, v in self.sessions.items() if time.monotonic() > v["until"]]:
                del self.sessions[old]
            self.sessions[sid] = {"person": person, "role": role, "until": time.monotonic() + SESSION_SECONDS}
            self.med._access_log({"event": "signed_in", "person": person, "role": role})
            return {"sid": sid, "role": role, "person": person, "pages": self.pages[role],
                    "seconds_left": SESSION_SECONDS}

    def session(self, sid: str | None) -> dict:
        s = self.sessions.get(sid or "")
        if not s or time.monotonic() > s["until"]:
            self.sessions.pop(sid or "", None)
            raise ApiError(401, "Please sign in again.")
        return s

    def sign_out(self, sid: str | None):
        s = self.sessions.pop(sid or "", None)
        if s:
            self.med._access_log({"event": "signed_out", "person": s["person"]})

    def _refused(self, who, what, why):
        self.live_refused.append({"who": who, "what": what[:80], "result": "refused", "why": why})
        del self.live_refused[:-200]

    def _need(self, s, perm, what=""):
        try:
            self.med.acl.require(s["person"], perm, what)
        except PermissionDenied as e:
            self._refused(s["person"], what or perm, "your role does not allow this")
            raise ApiError(403, str(e))

    # ------------------------------------------------------------------ views per role
    def state(self, sid: str | None) -> dict:
        with self.lock:
            s = self.session(sid)
            p, role = s["person"], s["role"]
            out = {"role": role, "person": p, "pages": self.pages[role],
                   "seconds_left": int(s["until"] - time.monotonic())}
            out["refused"] = self._refused_rows() if role != "User" else []
            if role == "User":
                out["requests"] = self._user(p)
            elif role == "Auditor":
                out["cases"] = self._auditor_cases(p)
            elif role == "Moderator":
                out["moderator"] = self._moderator()
            elif role == "Key custodian":
                out["keys"] = self._keys()
            elif role == "Developer":
                out["log"] = self._log_rows(p)
            if role != "User":
                out["timeline_cases"] = self._timeline_choices(p, role)
            if role != "Key custodian":      # which conversation each case this person may see belongs to
                visible = [r["id"] for r in out["requests"]] if role == "User" else out["timeline_cases"]
                out["case_conversations"] = {
                    case_id(r["msg_id"]): self.msg_conv.get(r["msg_id"], "")
                    for r in self.records if case_id(r["msg_id"]) in visible}
            return out

    def _refused_rows(self):
        return [{"who": a["who"], "what": a["what"], "result": a["result"], "why": a["why"]}
                for a in self.attempts if a["result"] == "refused"] + self.live_refused

    def _user(self, p):
        rows = []
        for rec in self.records:
            mid = rec["msg_id"]
            if self.med.requests.get(mid) != p:
                continue
            status = self.med.user_view(p, mid)
            kind = "fine" if status.startswith("Sent") else "blocked" if status.startswith("Not sent") else "person"
            note = {"fine": "Delivered to Agent B.", "blocked": "A reviewer stopped this request. It was not delivered.",
                    "person": "A person is checking this."}[kind]
            rows.append({"id": case_id(mid), "sent": _clock(self.received[mid]), "to": "Agent B",
                         "kind": kind, "status": status, "note": note})
        return rows

    def _auditor_cases(self, p):
        out = []
        for rec in self.records:
            if p not in rec["_spans"]:
                continue
            cid, dec = case_id(rec["msg_id"]), self.decisions.get((p, case_id(rec["msg_id"])))
            parts = []
            for k, t in enumerate(rec["_spans"][p]):
                kind, label, _ = ex.reviewer_item(t)
                done = (p, cid, k) in self.opened
                parts.append({"index": k, "kind": kind, "label": "Written by the agent" if kind == "agent" else label,
                              "opened": done})
            out.append({"id": cid, "received": _clock(self.received[rec["msg_id"]]),
                        "why": rec["reasons"][0] if rec["reasons"] else "Selected for a deep check",
                        "reasons": rec["reasons"], "reviewers": 2 if rec["two_person"] else 1,
                        "kind": "fine" if dec else "person", "status": "Decided" if dec else "Needs a person",
                        "decision": dec["decision"] if dec else None, "parts": parts,
                        "never_shown": rec["never_shown"], "total_parts": rec["spans_total"]})
        return out

    def open_part(self, sid, cid: str, part: int) -> dict:
        with self.lock:
            s = self.session(sid)
            p = s["person"]
            self._need(s, "redeem_view_token", f"open a part of {cid}")
            rec = next((r for r in self.records if case_id(r["msg_id"]) == cid), None)
            if rec is None or p not in rec["_spans"]:
                self._refused(p, f"Opens a part of {cid}", "this case was not assigned to you")
                raise ApiError(403, "This case was not assigned to you.")
            items = rec["_spans"][p]
            if not 0 <= part < len(items):
                raise ApiError(400, "No such part.")
            if (p, cid, part) in self.opened:
                self._refused(p, f"Opens part {part + 1} of {cid} a second time", "each part opens once")
                self.med._access_log({"event": "view_refused", "person": p, "msg_id": rec["msg_id"], "span": part})
                raise ApiError(403, "That part was already opened. It cannot be opened again.")
            tid, secret = self.med.view_tokens.issue(p, rec["msg_id"], 1000 + part)
            self.med.view_tokens.redeem(p, tid, secret, rec["msg_id"], 1000 + part)   # burned on use
            self.opened.add((p, cid, part))
            kind, label, body = ex.reviewer_item(items[part])
            return {"index": part, "kind": kind, "label": label, "body": body}

    def decide(self, sid, cid: str, decision: str, reason: str) -> dict:
        with self.lock:
            s = self.session(sid)
            p = s["person"]
            self._need(s, "decide", f"decide {cid}")
            if decision not in ("Approve", "Reject", "Escalate to Moderator"):
                raise ApiError(400, "Unknown decision.")
            rec = next((r for r in self.records if case_id(r["msg_id"]) == cid), None)
            if rec is None or p not in rec["_spans"]:
                self._refused(p, f"Decides {cid}", "this case was not assigned to you")
                raise ApiError(403, "This case was not assigned to you.")
            if (p, cid) in self.decisions:
                raise ApiError(409, "You already decided this case.")
            self.decisions[(p, cid)] = {"decision": decision, "reason": reason[:200]}
            self.med._access_log({"event": "ui_decision", "msg_id": rec["msg_id"], "by": p,
                                  "decision": decision, "reason_given": bool(reason)})
            return {"ok": True}

    def _moderator(self):
        rows = []
        for rec in self.records:
            if not rec["auditors"]:
                continue
            revs = [a for a in rec["auditors"] if not a["tie_break"]]
            verdicts = {a["verdict"] for a in revs}
            rows.append({"id": case_id(rec["msg_id"]), "reviewers": [{"person": a["person"], "verdict": a["verdict"].capitalize()}
                                                                    for a in revs],
                         "result": rec["label"], "tie": len(verdicts) > 1 or rec["tie_break"],
                         "two_person": rec["two_person"], "kind": "fine"})
        return {"cases": rows, **self._quarantine_rows()}

    def _quarantine_rows(self) -> dict:
        quarantines = [{"agent": a, "since": _clock(self.q_since.get(a, time.time())), "reason": ex.quarantine(r)}
                       for a, r in self.med.quarantined.items()]
        counts: dict[tuple, int] = {}
        for h in self.moderator_history:
            counts[(h["agent"], h["reason"])] = counts.get((h["agent"], h["reason"]), 0) + 1
        history = [{"agent": a, "reason": r, "times": n} for (a, r), n in counts.items()]
        return {"quarantines": quarantines, "history": history}

    def release(self, sid, agent: str, reason: str) -> dict:
        with self.lock:
            s = self.session(sid)
            self._need(s, "manage_quarantine", f"release {agent}")
            if not reason.strip():
                self._refused(s["person"], f"Releases {agent} without a reason", "a written reason is required")
                raise ApiError(400, "A written reason is required.")
            if agent not in self.med.quarantined:
                raise ApiError(404, "That sender is not quarantined.")
            why = ex.quarantine(self.med.quarantined[agent])
            self.med.release(s["person"], agent)
            self.med._access_log({"event": "release_reason", "agent": agent, "reason_given": True})
            self.moderator_history.append({"agent": agent, "reason": why, "released": True})
            return {"ok": True}

    def _keys(self):
        desk, rows = self.med.desk, []
        for person, ring in desk.reviewers.items():
            batches = sorted(set(ring.keyring._batch_of.values())) or ["none"]
            rows.append({"reviewer": person, "batch": batches[-1], "left": desk.queues[person].remaining(),
                         "total": desk.key_batch, "approved_by": desk.custodian, "kind": "fine"})
        return {"batches": rows, "holds_private_keys": desk.holds_private_keys(),
                "custodian": desk.custodian}

    def refill(self, sid, reviewer: str) -> dict:
        with self.lock:
            s = self.session(sid)
            self._need(s, "generate_keys", f"key batch for {reviewer}")
            if reviewer not in self.med.desk.reviewers:
                raise ApiError(404, "Unknown reviewer.")
            self.med.desk.refill(reviewer, by=s["person"])
            return {"ok": True}

    def _log_rows(self, p):
        self.med.acl.require(p, "view_redacted_logs")
        rows = []
        for e in self.med.log.entries[-500:]:
            r = e["record"]
            msg = r.get("msg_id")
            if "redacted_text" in r:
                text = r["redacted_text"]
                detail = "withheld (escalated)" if text.startswith("[withheld") else text
            else:
                bits = []
                for k, v in r.items():
                    if k in ("kind", "event", "msg_id"):
                        continue
                    if k in SENSITIVE_FIELDS:
                        v = "[redacted]"
                    bits.append(f"{k}: {scrub(str(v))[:70]}")
                detail = "; ".join(bits[:3])
            rows.append({"seq": e["seq"], "time": time.strftime("%H:%M:%S", time.localtime(e["time"])),
                         "event": r.get("event") or ("message_outcome" if "outcome" in r else r.get("kind", "record")), "case": case_id(msg) if msg and MSG_ID.match(msg) else "—",
                         "detail": detail, "hash": e["hash"][:8],
                         "withheld": "withheld" in detail or "[redacted]" in detail})
        rows.reverse()                                   # newest first
        return {"rows": rows, "total": len(self.med.log.entries)}

    def verify(self, sid) -> dict:
        with self.lock:
            s = self.session(sid)
            self._need(s, "view_redacted_logs", "verify chain")
            return {"ok": self.med.log.verify(), "records": len(self.med.log.entries)}

    # ------------------------------------------------------------------ timeline (no sealed content for anyone)
    def _timeline_choices(self, p, role):
        recs = [r for r in self.records if role != "Auditor" or p in r["_spans"]]
        return [case_id(r["msg_id"]) for r in recs]

    def timeline(self, sid, cid: str) -> dict:
        with self.lock:
            s = self.session(sid)
            if s["role"] == "User":
                raise ApiError(403, "Users only see the status of their requests.")
            if cid not in self._timeline_choices(s["person"], s["role"]):
                self._refused(s["person"], f"Reads the story of {cid}", "not available to your role or assignment")
                raise ApiError(403, "That case is not available to you.")
            rec = next(r for r in self.records if case_id(r["msg_id"]) == cid)
            tr = rec["trace"]
            if tr is None:
                return {"id": cid, "steps": [
                    {"title": "Decision", "text": f"{rec['label']}. {rec['why']}", "kind": "held"},
                    {"title": "Why", "text": "; ".join(rec["reasons"]) or "Stopped before analysis.", "kind": "held"},
                    {"title": "What reached Agent B", "text": "Nothing.", "kind": "held"}]}
            cons, smp = tr["7_semantic_consistency"], tr["2_sampling_trigger"]
            agree = cons["declared_vs_decoded"] == "agree"
            steps = [
                ("Received", "Agent A sent a message to Agent B through the mediator. The signature and replay checks passed.", "fine"),
                ("Understood", "The mediator read the message and compared it with what Agent A said it wanted. "
                               + ("They agree." if agree else "They do not agree."), "fine" if agree else "person"),
                ("Checked how closely", f"{ex.TRIGGER.get(smp['mode'], smp['mode'])} Signs of risk: {ex.risks(smp['risk_factors'])}.", "fine"),
            ]
            shadow = next((st for st in rec["steps"] if st[0].startswith("Tried on a safe")), None)
            if shadow:
                ok = shadow[2] == "ok"
                steps.append(("Test copy of Agent B", "A safe copy of Agent B did what the message says." if ok else
                              "A safe copy of Agent B did something the message does not say.", "fine" if ok else "blocked"))
            steps.append(("Decision", f"{rec['label']}. {rec['why']}", "fine" if rec["tone"] == "ok" else "blocked" if rec["tone"] == "bad" else "person"))
            n = len(rec["auditors"])
            steps.append(("Who saw what", (f"{n} person{'s' if n != 1 else ''} opened parts of the message, each part once. "
                                           f"{rec['never_shown']} of {rec['spans_total']} parts were never shown to anyone.") if n else
                          "No person saw this message.", "fine"))
            steps.append(("What reached Agent B", "The message, in a standard form." if rec["forwarded"] else "Nothing.",
                          "fine" if rec["forwarded"] else "held"))
            return {"id": cid, "steps": [{"title": a, "text": b, "kind": c} for a, b, c in steps]}
