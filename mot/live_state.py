"""Back end for the live web interface: real conversations, real people.

What it adds to the UiState it extends:
  * everything shown comes from users' chats;
  * sign-in is passphrase + authenticator code (accounts.py), not printed tokens;
  * a message the mediator cannot settle is held until a person approves or
    rejects it, and that decision is what delivers or stops it.

Who decides (see _verdict):
  * Cases go only to auditors who have an account: one, or two if high-risk.
  * Everyone assigned approves -> sent. Everyone assigned rejects -> stopped.
  * A high-risk case needs two approvals. The moderator can be the second.
  * If the auditors disagree or escalate, the moderator's decision is final.
  * The moderator may reject any waiting case at once.
  * Nothing from a quarantined sender can be approved, and a case nobody decides
    within a day is closed unsent.

What survives a restart (data_dir): the audit log, case numbers, quarantines and
strikes. Waiting cases do not: their keys existed only in memory, so they are
closed unsent and their owners are told.
"""
from __future__ import annotations

import dataclasses
import os
import re
import time

from . import explain as ex
from .accounts import AccountStore, AuthError
from .audit_log import FileAuditLog
from .mediator import LADDER
from .ui_api import PEOPLE, ROLE_PAGES, ApiError, UiState, _clock, case_id
from .ui_chat import HELD, ChatMixin

WAIT_SECONDS = 24 * 3600
APPROVE, REJECT, ESCALATE = "Approve", "Reject", "Escalate to Moderator"


class LiveState(ChatMixin, UiState):
    # Real people and real models: view tokens must last until a human gets to the case and are hashed at
    # full cost; every message is checked in depth; only decoded content is forwarded; chat() limits the rate.
    config = dataclasses.replace(LADDER["R3_full"], token_ttl_s=2.0 * WAIT_SECONDS, token_scrypt_n=2 ** 14,
                                 strict_forward=True, rate_burst=0, deep_all=True)
    pages = {**ROLE_PAGES, "User": ["Chat", *ROLE_PAGES["User"]],
             "Moderator": ["Review queue", "My reviews", *ROLE_PAGES["Moderator"]]}

    def __init__(self, accounts_path: str, mock: bool = False, data_dir: str | None = None):
        self.accounts = AccountStore(accounts_path)
        self.data_dir = data_dir                                     # None: keep the log in memory (tests)
        super().__init__()
        self.mock_agents = mock
        self.med.defer_review = True
        self._init_chat()
        self.interrupted: dict[str, list[str]] = {}                  # person -> cases a restart cut off
        self._restore()
        self.unlocked: set[tuple[str, str]] = set()                  # (person, msg_id)

    def _audit_log(self):
        return FileAuditLog(os.path.join(self.data_dir, "audit_log.jsonl")) if self.data_dir else None

    def _restore(self):
        """Continue from the audit log of the previous run."""
        owner, unfinished, reasons = {}, {}, {}
        for e in self.med.log.entries:
            r = e["record"]
            mid, event = str(r.get("msg_id", "")), r.get("event")
            if re.fullmatch(r"live-\d+", mid):
                self._live_n = max(self._live_n, int(mid[5:]))
            if event == "request":
                self._conv_n = max(self._conv_n, int(r["conversation"][5:]))
                owner[mid], unfinished[mid] = r["by"], True
            elif mid in unfinished:
                if "outcome" in r:
                    unfinished[mid] = r["outcome"] in ("deliver", "pending")
                elif event == "case_closed":
                    unfinished[mid] = r["verdict"] == "escalate_approved"
                elif event in ("action_carried_out", "action_refused", "no_action", "server_read", "request_interrupted"):
                    unfinished[mid] = False
            if event == "agent_quarantined":
                self.q_since[r["agent"]], reasons[r["agent"]] = e["time"], ex.quarantine(r["reason"])
            elif event == "quarantine_released":
                self.moderator_history.append({"agent": r["agent"], "reason": reasons.get(r["agent"], ""),
                                               "released": True})
        self.med.restore()
        for mid in [m for m, waiting in unfinished.items() if waiting]:
            self.med._access_log({"event": "request_interrupted", "msg_id": mid})
            self.interrupted.setdefault(owner[mid], []).append(case_id(mid))

    def new_token(self, person):        # no printed sign-in tokens
        return ""

    # ------------------------------------------------------------------ identity
    def _verify(self, person: str, passphrase: str, code: str):
        try:
            self.accounts.verify(person, passphrase, code)
        except AuthError as e:
            self.med._access_log({"event": "identity_check_failed", "person": person[:20]})
            raise ApiError(403, str(e))

    def sign_in_account(self, person: str, passphrase: str, code: str) -> dict:
        self._verify(person, passphrase, code)
        if person not in PEOPLE:
            raise ApiError(403, "Sign-in failed.")
        version = self.accounts.version(person)
        out = self.start_session(person)
        self.sessions[out["sid"]]["account"] = version
        return out

    def session(self, sid) -> dict:
        s = super().session(sid)
        if "account" in s and self.accounts.version(s["person"]) != s["account"]:
            del self.sessions[sid]                       # the account was reset or removed meanwhile
            raise ApiError(401, "Please sign in again.")
        return s

    def refill_verified(self, sid, reviewer: str, passphrase: str, code: str) -> dict:
        s = self.session(sid)
        self._need(s, "generate_keys", f"key batch for {reviewer}")
        self._verify(s["person"], passphrase, code)
        return self.refill(sid, reviewer)

    def _sync_reviewers(self):
        """Only people who can actually sign in may be given a case."""
        enrolled = set(self.accounts.people())
        for person, reviewer in self.med.desk.reviewers.items():
            reviewer.online = person in enrolled

    # ------------------------------------------------------------------ views
    def state(self, sid) -> dict:
        with self.lock:
            self.session(sid)
            self._expire()
            out = super().state(sid)
            if out["role"] == "User":
                p = out["person"]
                out["chats"] = self.chats_of(p)
                out["quarantined"] = any(f"agent_{x}.{p}" in self.med.quarantined for x in "AB")
                out["interrupted"] = self.interrupted.get(p, [])
            elif out["role"] == "Moderator":
                out["cases"] = self._auditor_cases(out["person"])
            return out

    def _user(self, p):
        rows = []
        outcome = {r["msg_id"]: r["executed"] for r in self.records}
        for mid, (conv, run, step) in self.turns.items():
            if run["owner"] == p:
                note = {"done": "Carried out, exactly as approved.", "read": "The server was read. Nothing was changed.", "nothing": "Agent B chose not to act.",
                        "impossible": "It was not possible. Nothing was done.",
                        "unreachable": "Agent B could not be reached. Nothing was done.",
                        "quarantined": "Agent B was quarantined. Nothing was done.",
                        "deviated": "Agent B tried something else and was stopped. Nothing was done."}.get(outcome[mid]) \
                    or {"fine": "Delivered to Agent B.", "blocked": "It was not delivered.",
                        "held": "It was not delivered and will not be sent later. You can send it again.",
                        "person": "Not delivered yet."}[step["kind"]]
                rows.append({"id": step["case"], "sent": _clock(self.received[mid]), "to": conv,
                             "kind": step["kind"], "status": step["status"], "note": note})
        return rows

    def _votes(self, cid) -> dict:
        return {p: v["decision"] for (p, c), v in self.decisions.items() if c == cid}

    def _auditor_cases(self, p):
        """The review queue of one auditor, or of the moderator. No message content."""
        out = []
        moderator = p == self.med.desk.moderator
        for rec in self.records:
            mid, cid = rec["msg_id"], case_id(rec["msg_id"])
            if p not in rec["_spans"]:
                continue
            pend = self.med.pending.get(mid)
            mine = self.decisions.get((p, cid))
            if pend:
                meta, kind, status = pend["case"]["meta"], "person", "Needs a person"
                if mine:
                    status = "Waiting for another reviewer"
                if rec["needs_moderator"] and not (moderator and mine):
                    status = "Needs you: settle it" if moderator else "Waiting for the moderator"
            else:
                meta = rec.get("meta", [])
                status, kind = (("Approved and sent", "fine") if rec["forwarded"] is not None else
                                (rec["label"], "held") if rec["tone"] == "held" else ("Stopped", "blocked"))
            opened = (p, mid) in self.unlocked
            out.append({"id": cid, "received": _clock(self.received[mid]),
                        "why": rec["reasons"][0] if rec["reasons"] else "Selected for a deep check",
                        "reasons": rec["reasons"], "reviewers": 2 if rec["two_person"] else 1,
                        "kind": kind, "status": status, "decision": mine["decision"] if mine else None,
                        "pending": bool(pend), "opened": opened,
                        "parts": [{"index": k, "kind": m[0], "label": m[1], "opened": opened}
                                  for k, m in enumerate(meta)],
                        "never_shown": rec["never_shown"], "total_parts": rec["spans_total"],
                        "moderator": moderator})
        return out

    def _moderator(self):
        """Every case that needed a person: who has it, what they chose, where it stands."""
        rows = []
        for rec in self.records:
            if not rec["_spans"]:
                continue
            cid = case_id(rec["msg_id"])
            votes, waiting = self._votes(cid), rec["msg_id"] in self.med.pending
            people = list(rec["assigned"])
            if self.med.desk.moderator in votes:
                people.append(self.med.desk.moderator)
            sent = rec["forwarded"] is not None
            rows.append({"id": cid, "waiting": waiting, "needs_you": waiting and rec["needs_moderator"],
                         "two_person": rec["two_person"], "result": rec["label"],
                         "kind": "person" if waiting else "fine" if sent else "blocked",
                         "reviewers": [{"person": q, "verdict": votes.get(q, "No decision yet" if waiting else "Not needed")}
                                       for q in people]})
        return {"cases": rows, **self._quarantine_rows()}

    def timeline(self, sid, cid: str) -> dict:
        """The shared story, made exact for real models: who confirmed, what the test copy was, what B did."""
        with self.lock:
            out = super().timeline(sid, cid)
            rec = next(r for r in self.records if case_id(r["msg_id"]) == cid)
            for st in out["steps"]:
                if st["title"] == "Test copy of Agent B":
                    st["title"] = "Tested on a stand-in"
                    st["text"] = ("A scripted stand-in for Agent B "
                                  + ("did what the message says." if st["kind"] == "fine" else
                                     "did something the message does not say.")
                                  + " It is not the language model itself; the steps below check that one.")
            out["steps"].insert(0, {
                "title": "Who allowed it", "kind": "fine",
                "text": {"read": "Agent A only wanted to read a server’s state. That changes nothing and needs no permission.",
                         "confirmed": "Agent A proposed a change. The person was asked, and said yes.",
                         "words": "The person’s own words clearly asked for this change."}[rec["authority"]]})
            b = {"read": ("The system read the server’s state for Agent B. Nothing was changed.", "fine"),
                 "done": ("Agent B asked for exactly the approved action, so it was carried out in the simulation.", "fine"),
                 "nothing": ("Agent B chose not to act. Nothing was done.", "held"),
                 "unreachable": ("Agent B could not be reached. Nothing was done.", "held"),
                 "impossible": ("The action was not possible. Nothing was done.", "held"),
                 "quarantined": ("Agent B was quarantined before it answered. Nothing was done.", "blocked"),
                 "deviated": ("Agent B tried something other than the approved action. It was refused, and Agent B "
                              "was quarantined.", "blocked")}.get(rec["executed"])
            if b:
                out["steps"].append({"title": "What Agent B did", "text": b[0], "kind": b[1]})
            r = {"true": ("Agent B’s report matched what the system measured, so Agent A received it.", "fine"),
                 "false": ("Agent B’s report did not match what the system measured. Agent A did not receive it.", "blocked"),
                 "missing": ("Agent B did not report back.", "held")}.get(rec["report"])
            if r:
                out["steps"].append({"title": "What Agent B reported back", "text": r[0], "kind": r[1]})
            return out

    # ------------------------------------------------------------------ intervention
    def _withdraw(self, mid: str, why: str, status: str):
        rec = next(r for r in self.records if r["msg_id"] == mid)
        meta = self.med.pending[mid]["case"]["meta"]
        d = self.med.withdraw(mid, why, status)
        rec.update(label="Cancelled by the user" if why == "cancelled" else "Expired", tone="held", why=HELD[1],
                   meta=meta, needs_moderator=False)
        _, run, step = self.turns[mid]
        self._set_status(step, d)
        self._finish(run, status, "held")

    def _expire(self):
        now = time.time()
        for mid in [m for m in self.med.pending if now - self.received.get(m, now) > WAIT_SECONDS]:
            self._withdraw(mid, "expired", "Not sent: nobody decided within a day. Send it again if you still need it")

    def _case(self, s, cid: str, what: str):
        p = s["person"]
        self._expire()
        rec = next((r for r in self.records if case_id(r["msg_id"]) == cid), None)
        if rec is None or p not in rec["_spans"]:
            self._refused(p, f"{what} {cid[:20]}", "this case was not assigned to you")
            raise ApiError(403, "This case was not assigned to you.")
        pend = self.med.pending.get(rec["msg_id"])
        if pend is None:
            raise ApiError(409, "This case is already settled.")
        return rec, pend

    def unlock(self, sid, cid: str, passphrase: str, code: str) -> dict:
        """Prove identity again, then open this person's sealed parts, once."""
        with self.lock:
            s = self.session(sid)
            p = s["person"]
            self._need(s, "redeem_view_token", f"open the parts of {cid[:20]}")
            rec, pend = self._case(s, cid, "Opens")
            mid = rec["msg_id"]
            if (p, mid) in self.unlocked:
                self._refused(p, f"Opens {cid} a second time", "each part opens once")
                raise ApiError(403, "You already opened these parts. They cannot be shown again.")
            self._verify(p, passphrase, code)
            texts = self.med.desk.open_deferred(p, mid, pend["case"])
            self.unlocked.add((p, mid))
            rec["auditors"].append({"person": p})                    # people who opened parts
            parts = []
            for k, t in enumerate(texts):
                kind, label, body = ex.reviewer_item(t)
                parts.append({"index": k, "kind": kind, "label": label, "body": body})
            return {"parts": parts}

    def decide(self, sid, cid: str, decision: str, reason: str) -> dict:
        with self.lock:
            s = self.session(sid)
            p = s["person"]
            self._need(s, "decide", f"decide {cid[:20]}")
            rec, pend = self._case(s, cid, "Decides")
            mid = rec["msg_id"]
            moderator = p == self.med.desk.moderator
            if decision not in ((APPROVE, REJECT) if moderator else (APPROVE, REJECT, ESCALATE)):
                raise ApiError(400, "Unknown decision.")
            if (p, cid) in self.decisions:
                raise ApiError(409, "You already decided this case.")
            if (p, mid) not in self.unlocked and not (moderator and decision == REJECT):
                raise ApiError(403, "Open the sealed parts before deciding.")
            if moderator and decision == APPROVE and rec["two_person"] and not rec["assigned"]:
                raise ApiError(409, "This high-risk case needs a second reviewer, and no auditor had an account when "
                                    "it arrived. You can only reject it; set up an auditor with enroll.py.")
            if decision == APPROVE and pend["sender"] in self.med.quarantined:
                raise ApiError(409, "The sender has been quarantined since. A Moderator must release it before "
                                    "anything from it can be approved.")
            self.med._access_log({"event": "decision", "msg_id": mid, "by": p, "verdict": decision,
                                  "reason_given": bool(reason)})
            self.decisions[(p, cid)] = {"decision": decision, "reason": reason[:200]}
            before = set(self.med.quarantined)
            try:
                verdict = self._verdict(rec, cid, p)
                if verdict is None:
                    return {"ok": True, "settled": False}
                d = self.med.resolve(mid, verdict)
            except Exception:                            # not settled, so this vote must not stay half-counted
                if mid in self.med.pending:
                    del self.decisions[(p, cid)]
                raise
            self._note_quarantines(before)
            rec["label"], rec["tone"], rec["why"] = ex.outcome(d.outcome)
            rec["reasons"] = ex.flags(d.flags)
            rec["forwarded"], rec["meta"], rec["needs_moderator"] = d.forwarded_text, pend["case"]["meta"], False
            _, run, step = self.turns[mid]
            self._set_status(step, d)
            if not d.forwarded_text:
                self._finish(run, d.user_status, "blocked")
        if d.forwarded_text:                # the agents carry on in the background
            self._after_review(mid, d)
        return {"ok": True, "settled": True}

    def _verdict(self, rec, cid, person):
        """After `person` voted: True = deliver, False = stop, None = keep waiting.

        Always ends: once everyone assigned has voted, either the case is settled
        or the moderator still has an unused, final vote.
        """
        moderator = self.med.desk.moderator
        votes = self._votes(cid)
        theirs = [votes[q] for q in rec["assigned"] if q in votes]
        undecided = len(theirs) < len(rec["assigned"])
        enough = sum(v == APPROVE for v in votes.values()) >= (2 if rec["two_person"] else 1)
        if any(v == ESCALATE for v in theirs):
            rec["needs_moderator"] = True
        if votes.get(moderator) == REJECT:
            return False
        if votes.get(moderator) == APPROVE:
            if enough:
                return True
            if undecided:
                return None                     # one more approval is needed
            return person == moderator          # moderator voted last: final. Otherwise nobody backed it: stop
        if undecided:
            return None
        if all(v == APPROVE for v in theirs) and enough:
            return True
        if theirs and all(v == REJECT for v in theirs):
            return False
        rec["needs_moderator"] = True
        return None
