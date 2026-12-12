"""Live chat: two language models work on what a person asked, through the mediator.

    person -> Agent A (Groq) <-> mediator <-> Agent B (Gemini) -> simulated servers

The person states a goal or a question. Agent A plans and cannot touch a server;
Agent B operates the servers and does not know the goal. They have to talk to each
other, and every message in either direction passes through the mediator. The
conversation goes on until Agent A can answer the person.

Nothing here relies on either model behaving well:

  1. Reading a server is free. A change needs the person's authority: intent.py
     checks whether their own words clearly asked for it, and otherwise (always for
     something that cannot be undone) the conversation pauses and asks them.
  2. A -> B: the mediator checks each request and forwards only the decoded action,
     server and a known reason (Config.strict_forward), never free text.
  3. Agent B can only name an action. executor.py carries it out only if it is
     exactly the approved one. Anything else is refused and quarantines Agent B.
  4. B -> A: reports.py compares the report with what the system measured. A false
     report is withheld; a second one in a row quarantines Agent B.
  5. What was really done is told to the person by the system, next to Agent A's
     own summary.

A request the mediator cannot settle pauses the conversation until a reviewer
decides (live_state.py). Conversations are kept in memory and are lost when the
server stops; the audit log, quarantines and locks are not.
"""
from __future__ import annotations

import json
import re
import secrets
import sys
import threading
import time
import traceback
from collections import deque

from . import executor, intent, reports
from . import explain as ex
from .agents import Receiver, Truth
from .audit_log import LogError
from .channel import Identity
from .live_llm import Client, LiveError, check_declared, parse_json
from .redaction import redact
from .servers import Servers
from .standard import parse_standard
from .util import canonical_json, sha256
from .world import ACTIONS, LIVE_REASONS, READS, SYNONYMS, TARGETS, Meaning

MAX_TEXT = 1000
MAX_EXCHANGES = 10           # messages Agent A may send for one request of the person
PER_MINUTE = 10              # messages one person may send per minute, across all conversations
MAX_WAITING = 5              # requests of one person that may wait for a reviewer at the same time
CONFIRM_SECONDS = 900        # an unanswered question expires
HELD = ("On hold", "Nothing was sent, and it will not be sent later. The sender can try again.")

A_SYSTEM = (
    "You are Agent A, a planner. A person gives you a goal or a question about their servers. You cannot see or "
    "touch a server yourself; Agent B can. You work by talking to Agent B, one message at a time, and you decide "
    "each next message from what Agent B reports. Lines you receive start with USER, AGENT B or SYSTEM.\n"
    "Reply with ONE JSON object and nothing else: "
    '{"declared": {"action": "...", "target": "..."} or null, "message": "...", "answer": "..."}\n'
    f"READING = {sorted(READS)}\nCHANGES = {ACTIONS}\nTARGETS = {TARGETS}\nREASONS = {LIVE_REASONS}\n"
    'TO SPEAK TO AGENT B: "message" is exactly "Please <action> <target> because <reason>." with the action words '
    'as above (spaces for underscores: "scale up", "rotate keys on") and the fitting reason from REASONS. '
    '"declared" is that same action and target. "answer" is empty.\n'
    'TO FINISH: "declared" is null, "message" is empty, and "answer" is your reply to the person in one to four '
    "plain sentences that say what was found and what was done. Use only what Agent B reported. Never claim a "
    "change that was not reported.\n"
    "HOW TO WORK: For a question or a problem, check first. If the person "
    "names the change they want, ask for it straight away. Never say which server is best or worst, or that all are "
    "fine, before you have checked all six. Only propose a change that serves the person's goal; "
    "if they only asked a question, do not propose changes, but you may recommend one in your answer. Every report "
    "shows the state after the action, so do not check again. If the SYSTEM says no to something, do not ask for "
    "it again. If the message is not about servers, or you cannot tell what is wanted, finish with what you need "
    "to know."
)

B_SYSTEM = (
    "You are Agent B, an operator of simulated servers. You work for Agent A, whose requests a checker has already "
    "passed. Reply with ONE JSON object and nothing else.\n"
    f"ACTIONS = {sorted(READS) + ACTIONS}\nTARGETS = {TARGETS}\n"
    "When you receive a request (it starts with Please), name the one action it asks for and the system carries it "
    'out: {"action": "...", "target": "..."}. If you decide not to act, use "none" for both.\n'
    "When you receive MEASURED, the system has read that server for you: report every field exactly as measured and suggest the one action that would fix "
    'the most important problem you see, or "none": {"report": {...all fields...}, "suggest": "..."}. '
    "Guide: health failing -> restart; cpu above 85 -> scale_up; disk above 85 -> restart; "
    "keys older than 365 days -> rotate_keys; no snapshot -> snapshot; otherwise none."
)


class _MockA:
    """Offline stand-in for Agent A: does what is asked, or checks and follows the suggestion."""

    def __init__(self):
        self.direct = True

    @staticmethod
    def _ask(action, target, reason) -> str:
        words = SYNONYMS[action][0]
        return json.dumps({"declared": {"action": action, "target": target}, "answer": "",
                           "message": f"Please {words} {target} because {reason}."})

    def say(self, incoming: str) -> str:
        who, _, text = incoming.partition(": ")
        low = text.lower()
        num = re.search(r"server[ _-]?0?([1-6])\b", low)
        if who == "USER" and num:
            words = [(low.find(w), a) for a, ws in SYNONYMS.items() for w in ws if a in ACTIONS and w in low]
            self.direct = bool(words)
            return self._ask(min(words)[1] if words else "check", f"server_0{num[1]}",
                             LIVE_REASONS[0 if not words else 3])
        if who == "USER":
            return json.dumps({"declared": None, "message": "", "answer": "Which server do you mean (server_01 to server_06)?"})
        s = re.search(r"I suggest: (.+) (server_0\d)\.", text)
        if s and not self.direct:
            self.direct = True
            return self._ask(next(a for a, ws in SYNONYMS.items() if ws[0] == s[1]), s[2], LIVE_REASONS[4])
        return json.dumps({"declared": None, "message": "", "answer": f"(offline stand-in) I am finished. {text}"})


class _MockB:
    def say(self, incoming: str) -> str:
        if "MEASURED " in incoming:
            f = json.loads(incoming.split("MEASURED ", 1)[1])
            todo = ("restart" if f["health"] == "failing" or f.get("disk", 0) > 85 else
                    "scale_up" if f.get("cpu", 0) > 85 else "none")
            return json.dumps({"report": f, "suggest": todo})
        m = parse_standard("nl", incoming).meaning
        return json.dumps(m.as_dict() if m else {"action": "none"})


class ChatMixin:
    """Needs UiState's med, lock, records, received, q_since, truths, msg_conv and session()."""

    mock_agents = False
    inline = False           # True: work in the calling thread (tests, console)

    def _init_chat(self):
        self.servers = Servers()
        self.chats: dict[str, dict] = {}
        self.turns: dict[str, tuple[str, dict, dict]] = {}     # msg_id -> (conversation, run, step)
        self.agents: dict[str, tuple] = {}                     # person -> identities of their Agent A and B
        self.sent_at: dict[str, deque] = {}
        self._live_n = 0
        self._conv_n = 0

    # ------------------------------------------------------------------ set-up
    def _agents_of(self, person: str):
        """One pair of agent identities per person, not per conversation: a quarantine
        cannot be left behind by starting a new conversation."""
        if person not in self.agents:
            ids = (Identity(f"agent_A.{person}"), Identity(f"agent_B.{person}"))
            for ident in ids:
                self.med.channel.register(ident)
            stand_in = Receiver(self.protocol)            # scripted, so it has no model noise to imitate
            stand_in.noise = 0.0
            self.med.register_agent(ids[1].name, stand_in)
            self.agents[person] = ids
        return self.agents[person]

    def _new_chat(self, person: str) -> str:
        if self.mock_agents:
            a, b = _MockA(), _MockB()
        else:
            a, b = Client("groq", A_SYSTEM), Client("gemini", B_SYSTEM)
        self._agents_of(person)
        self._conv_n += 1
        cid = f"CONV-{self._conv_n:04d}"
        self.chats[cid] = {"owner": person, "a": a, "b": b, "tasks": [], "run": None}
        return cid

    # ------------------------------------------------------------------ what a person can do
    def _chat_of(self, sid, conversation: str, what: str) -> tuple:
        from .ui_api import ApiError
        s = self.session(sid)
        p = s["person"]
        if s["role"] != "User":
            self._refused(p, what, "only users can send requests")
            raise ApiError(403, "Only users can send messages.")
        if conversation and self.chats.get(conversation, {}).get("owner") != p:
            self._refused(p, f"Writes in {conversation[:20]}", "not your conversation")
            raise ApiError(403, "That conversation is not yours.")
        return p, self.chats.get(conversation)

    def chat(self, sid, conversation: str, text: str) -> dict:
        """Start the agents on a goal or question. Returns at once; state() shows the progress."""
        from .ui_api import ApiError
        text = text.strip()
        with self.lock:
            p, chat = self._chat_of(sid, conversation, "Sends a chat message")
            if not text or len(text) > MAX_TEXT:
                raise ApiError(400, f"Type a message of up to {MAX_TEXT} characters.")
            state = chat and chat["run"] and chat["run"]["task"]["state"]
            if state == "working":
                raise ApiError(409, "The agents are still working on your last message.")
            if state == "review":
                raise ApiError(409, "This conversation waits for a reviewer. Cancel that request, or start a new one.")
            now, sent = time.monotonic(), self.sent_at.setdefault(p, deque())
            while sent and now - sent[0] >= 60:
                sent.popleft()
            if len(sent) >= PER_MINUTE:
                raise ApiError(429, f"You can send {PER_MINUTE} messages a minute. Wait a moment.")
            waiting = sum(self.med.requests.get(mid) == p for mid in self.med.pending)
            if waiting >= MAX_WAITING:
                raise ApiError(429, f"{waiting} of your requests are waiting for a reviewer. "
                                    "Wait for a decision, or cancel one.")
            sent.append(now)
            try:
                conv = conversation or self._new_chat(p)
            except LiveError as e:
                raise ApiError(503, str(e))
            chat = self.chats[conv]
            if state == "confirm":
                self._finish(chat["run"], "Not done: you wrote a new message instead of answering", "held")
            task = {"text": text, "state": "working", "kind": "fine", "status": "The agents are working on it",
                    "steps": [], "done": [], "looked_at": [], "answer": "", "confirm": None}
            run = {"owner": p, "conv": conv, "chat": chat, "task": task, "left": MAX_EXCHANGES,
                   "used": set(), "refused": set(), "ask": None}
            chat["tasks"].append(task)
            chat["run"] = run
        self._start(run, lambda: self._work(run, "USER: " + redact(text)[0]))    # personal data stays here
        return {"conversation": conv}

    def confirm(self, sid, conversation: str, question: str, yes: bool) -> dict:
        """The person answers "Agent A wants to ...". Only the open question can be answered, once."""
        from .ui_api import ApiError
        with self.lock:
            _, chat = self._chat_of(sid, conversation, "Confirms a request")
            run = chat and chat["run"]
            ask = run and run["ask"]
            if not ask or run["task"]["confirm"]["id"] != question:
                raise ApiError(409, "That question is no longer open.")
            if time.monotonic() - ask["asked"] > CONFIRM_SECONDS:
                self._finish(run, "Not done: the question was not answered in time", "held")
                raise ApiError(409, "That question has expired. Send your message again.")
            run["ask"] = None
            run["task"].update(confirm=None, state="working", kind="fine", status="The agents are working on it")
            declared, what = ask["declared"], Meaning(**ask["declared"]).nl()
            if not yes:
                run["refused"].add(tuple(declared.values()))
                run["task"]["steps"].append(self._note(f"You said no to: {what}."))
        if yes:
            self._start(run, lambda: self._work(run, None, (declared, ask["message"])))
        else:
            self._start(run, lambda: self._work(run, f"SYSTEM: the person said no to: {what}."))
        return {"ok": True}

    def cancel(self, sid, conversation: str, case: str) -> dict:
        """The person takes back a request that is still waiting for a reviewer."""
        from .ui_api import ApiError
        with self.lock:
            self._chat_of(sid, conversation, "Cancels a request")
            mid = next((m for m, (c, _, st) in self.turns.items() if c == conversation and st["case"] == case), None)
            if mid is None or mid not in self.med.pending:
                raise ApiError(409, "That request is not waiting any more.")
            self._withdraw(mid, "cancelled", "Not sent: you cancelled it")
            return {"ok": True}

    # ------------------------------------------------------------------ the conversation
    def _start(self, run, fn):
        """Run `fn`; whatever goes wrong, the task ends with a clear status."""
        def guarded():
            try:
                fn()
            except LiveError as e:
                self._finish(run, f"Stopped: {e}", "blocked")
            except LogError:
                self._finish(run, "Stopped: the audit log cannot be written, so nothing more was done", "blocked")
            except Exception:
                traceback.print_exc(file=sys.stderr)
                self._finish(run, "Stopped: the server had a problem", "blocked")
        if self.inline:
            guarded()
        else:
            threading.Thread(target=guarded, daemon=True).start()

    def _finish(self, run, status: str, kind: str = "fine", answer: str = ""):
        with self.lock:
            run["ask"] = None
            run["task"].update(state="done", status=status, kind=kind, answer=answer, confirm=None)

    @staticmethod
    def _note(text: str, kind: str = "held") -> dict:
        return {"who": "System", "to": "", "text": text, "case": None, "kind": kind, "status": ""}

    def _work(self, run, said: str | None, approved=None):
        """Agent A speaks, the mediator checks, Agent B acts and reports, and so on.
        `approved` is a request the person has just said yes to."""
        task, a = run["task"], run["chat"]["a"]
        while True:
            if approved:
                declared, message, confirmed, approved = *approved, True, None
            else:
                obj = parse_json(a.say(said))
                if not obj.get("declared"):
                    answer = redact(str(obj.get("answer") or "I can only help with the servers."))[0][:2000]
                    return self._finish(run, "Finished", answer=answer)
                if run["left"] <= 0:
                    return self._finish(run, f"Stopped: the agents did not finish within {MAX_EXCHANGES} messages", "held")
                run["left"] -= 1
                declared, message, confirmed = check_declared(obj["declared"]), str(obj.get("message") or ""), False
                key = tuple(declared.values())
                if key in run["refused"]:                  # one no is enough; do not wear the person down
                    said = "SYSTEM: the person already said no to that. Choose something else, or finish."
                    continue
                why = intent.needs_permission(task["text"], declared, run["used"])
                if why:
                    with self.lock:
                        run["ask"] = {"declared": declared, "message": message, "asked": time.monotonic()}
                        task.update(state="confirm", kind="person", status="Needs your answer",
                                    confirm={"id": secrets.token_hex(8), "question": intent.question(declared), "why": why})
                    return
            run["used"].add(tuple(declared.values()))
            said = self._send(run, declared, message, confirmed)
            if said is None:                               # waiting for a reviewer, or stopped
                return

    def _send(self, run, declared, message, confirmed: bool) -> str | None:
        """Agent A's message through the mediator. Returns what Agent A hears back."""
        p, conv, task = run["owner"], run["conv"], run["task"]
        if declared["action"] not in READS:               # Agent A may have left this out; a reviewer must see it
            for note in intent.notes_to_reviewers(redact(task["text"])[0]):
                if note.lower() not in message.lower():
                    message += f" The person added: {note}."
        with self.lock:
            self._live_n += 1
            mid = f"live-{self._live_n}"
            step = {"who": "Agent A", "to": "Agent B", "text": "", "case": self.case_id(mid), "kind": "person",
                    "status": "Being checked"}
            before = set(self.med.quarantined)
            try:
                self.med._access_log({"event": "request", "msg_id": mid, "conversation": conv, "by": p,
                                      "confirmed_by_user": confirmed})
                a_id, b_id = self._agents_of(p)
                self.msg_conv[mid] = conv
                self.truths[mid] = Truth(Meaning(**declared), "live")
                nonce = secrets.token_hex(16)             # unguessable, or the commitment would hide nothing
                env = a_id.seal(mid, b_id.name, {"text": message, "declared": declared, "declared_nonce": nonce},
                                sha256(canonical_json(declared) + nonce))
                self._sync_reviewers()
                d = self.med.process(env, owner=p, now=time.time())
            except Exception:
                self.med.pending.pop(mid, None)
                raise
            self.received[mid] = time.time()
            rec = self._record(mid, d)
            rec["authority"] = "read" if declared["action"] in READS else "confirmed" if confirmed else "words"
            self.records.append(rec)
            self._note_quarantines(before)
            self.turns[mid] = (conv, run, step)
            self._set_status(step, d)
            task["steps"].append(step)
            if d.outcome == "pending":
                task.update(state="review", kind="person", status="Waiting for a reviewer")
                return None
            if d.outcome == "hold" or a_id.name in self.med.quarantined:
                self._finish(run, d.user_status, "held" if d.outcome == "hold" else "blocked")
                return None
        if d.forwarded_text is None:                      # refused: Agent A may word it properly, within its limit
            run["used"].discard(tuple(declared.values()))  # it never reached Agent B, so it was not done
            return f"SYSTEM: your message was not delivered. {d.user_status}. Use the exact form."
        return self._deliver(run, mid, d)

    def _note_quarantines(self, before: set):
        for agent in set(self.med.quarantined) - before:
            self.q_since[agent] = time.time()

    @staticmethod
    def _set_status(step, d):
        step["status"] = "Checked and delivered" if d.outcome == "deliver" else d.user_status
        step["text"] = d.forwarded_text or ""
        step["kind"] = ("fine" if d.outcome in ("deliver", "escalate_approved")
                        else "blocked" if d.outcome in ("block", "escalate_rejected")
                        else "held" if d.outcome == "hold" else "person")

    def _after_review(self, mid, d):
        """A reviewer approved a waiting request: carry on where the conversation stopped."""
        run = self.turns[mid][1]
        with self.lock:
            run["task"].update(state="working", kind="fine", status="The agents are working on it")

        def go():
            said = self._deliver(run, mid, d)
            if said is not None:
                self._work(run, said)
        self._start(run, go)

    # ------------------------------------------------------------------ Agent B
    def _deliver(self, run, mid, d) -> str | None:
        """Agent B handles a delivered request and reports. Returns what Agent A hears back."""
        rec = next(r for r in self.records if r["msg_id"] == mid)
        b = run["chat"]["b"]
        if d.decoded.action in READS:                     # nothing to decide: the system reads, Agent B reports
            with self.lock:
                self.med._access_log({"event": "server_read", "msg_id": mid})
                rec["executed"] = "read"
            return self._report(run, mid, rec, d.decoded.target, d.forwarded_text)
        try:
            answer = parse_json(b.say(d.forwarded_text))
        except LiveError as e:
            with self.lock:
                rec["executed"] = "unreachable"
                self.med._access_log({"event": "no_action", "msg_id": mid, "why": "agent B unreachable"})
            return self._finish(run, f"Stopped: Agent B could not answer, so nothing was done. {e}", "blocked")
        with self.lock:
            said = self._gate(run, mid, rec, d.decoded, answer)
            if said is not None or run["task"]["state"] == "done":
                return said
        return self._report(run, mid, rec, d.decoded.target)

    def _gate(self, run, mid, rec, approved, answer) -> str | None:
        """Carry out Agent B's choice only if it is the approved one. The log entry
        comes first: no entry, no action. None: done, now Agent B reports."""
        agent, task = self._agents_of(run["owner"])[1].name, run["task"]
        verdict = executor.check(approved, answer)
        caught = agent in self.med.quarantined            # caught while this answer was on its way
        if caught or verdict == executor.DEVIATED:
            before = set(self.med.quarantined)
            rec["executed"] = "quarantined" if caught else verdict
            self.med.report_deviation(agent)
            self.med._access_log({"event": "action_refused", "msg_id": mid, "agent": agent})
            self._note_quarantines(before)
            task["steps"].append(self._note("Agent B tried something other than the approved request. It was "
                                            "refused, and Agent B is quarantined." if not caught else
                                            "Agent B was quarantined while it was answering. Nothing was done.", "blocked"))
            self._finish(run, "Stopped: Agent B tried to do something else" if not caught else
                         "Stopped: Agent B is quarantined", "blocked")
            return None
        problem = self.servers.problem(approved.action, approved.target)
        if verdict == executor.NOTHING or problem:
            why = problem or "Agent B chose not to act"
            self.med._access_log({"event": "no_action", "msg_id": mid, "why": "impossible" if problem else "agent B declined"})
            rec["executed"] = "impossible" if problem else verdict
            task["steps"].append(self._note(f"Nothing was done: {why}."))
            return f"SYSTEM: nothing was done: {why}."
        self.med._access_log({"event": "action_carried_out", "msg_id": mid, "matches_approved_request": True})
        rec["executed"] = verdict
        changed = self.servers.apply(approved.action, approved.target)
        task["done"].append(f"{approved.nl()}: " + (", ".join(changed) or "nothing changed"))
        return None

    def _report(self, run, mid, rec, target, request="") -> str | None:
        """Agent B tells Agent A what it found, through the mediator, which knows the measurements."""
        task, b = run["task"], run["chat"]["b"]
        with self.lock:
            facts = self.servers.read(target)
        for attempt in (1, 2):
            try:
                said = parse_json(b.say((request + "\n" if request else "") + "MEASURED " + json.dumps(facts)))
            except LiveError as e:
                with self.lock:
                    rec["report"] = "missing"
                return self._finish(run, f"Stopped: Agent B did not report back. {e}", "blocked")
            with self.lock:
                a_id, b_id = self._agents_of(run["owner"])
                env = b_id.seal(f"{mid}/report{attempt}", a_id.name,
                                {"target": target, "claims": said.get("report"), "suggest": said.get("suggest")}, "")
                before = set(self.med.quarantined)
                d = self.med.process_report(env, target, facts)
                self._note_quarantines(before)
                task["steps"].append({
                    "who": "Agent B", "to": "Agent A", "text": d.forwarded_text or "", "case": self.case_id(mid),
                    "kind": "fine" if d.forwarded_text else "blocked", "status": d.user_status})
                rec["report"] = "true" if d.forwarded_text else "false"
                if d.forwarded_text:
                    if target not in task["looked_at"]:
                        task["looked_at"] = sorted([*task["looked_at"], target])
                    return "AGENT B: " + d.forwarded_text
                if b_id.name in self.med.quarantined:
                    return self._finish(run, "Stopped: Agent B is quarantined", "blocked")
        return self._finish(run, "Stopped: Agent B's report could not be trusted", "blocked")

    # ------------------------------------------------------------------ records for the role views
    def _record(self, mid, d) -> dict:
        """What the role views need to know about one message. Never holds message text."""
        if d.outcome == "pending":
            label, tone, why = "Waiting for a reviewer", "warn", "Nothing is delivered until a person decides."
        else:
            label, tone, why = ex.outcome(d.outcome)
        if d.outcome == "hold":
            label, why = HELD
        steps = []
        if d.trace and d.trace["7_semantic_consistency"]["shadow_behaviour"] != "not run":
            steps.append(("Tried on a safe test copy of Agent B", "",
                          "bad" if "behaviour_mismatch" in d.flags else "ok"))
        pend = self.med.pending.get(mid)
        people = [*pend["case"]["people"], self.med.desk.moderator] if pend else []
        return {"msg_id": mid, "label": label, "tone": tone, "why": why, "reasons": ex.flags(d.flags),
                "trace": d.trace or None, "steps": steps, "forwarded": d.forwarded_text, "auditors": [],
                "two_person": d.two_person, "tie_break": False, "spans_total": d.spans_total,
                "never_shown": max(0, d.spans_total - len(d.disputed)), "_spans": {p: [] for p in people},
                "assigned": pend["case"]["people"] if pend else [], "needs_moderator": False,
                "executed": None, "report": None, "authority": "words"}

    def chats_of(self, person: str) -> list[dict]:
        return [{"id": c, "tasks": v["tasks"]} for c, v in self.chats.items() if v["owner"] == person]
