"""The review desk: how a human sees an escalated span, and only that span.

Flow for one escalated message:
  1. The moderator assigns reviewers: one auditor, or two different auditors
     when the case is high-risk (irreversible action or personal data in a
     disputed span): the two-person rule.
  2. The mediator seals ONLY the disputed spans (and the decoded translation),
     separately for each assigned reviewer, to that reviewer's next one-time
     public key. Undisputed spans are never stored in readable or sealed form.
  3. The token service issues each reviewer one view token per sealed item.
  4. A reviewer opens an item by redeeming the token, then decrypting with
     their own one-time private key. Both are destroyed by that single use.
  5. Each reviewer decides. If two reviewers disagree, the moderator breaks
     the tie with its own one-time token and key.

Failure handling (Batch 2):
  * Compromised auditor: canary cases with a known answer are mixed into each
    auditor's queue, and a share of single-reviewer decisions is spot-checked
    by a second auditor. An auditor whose canary accuracy falls too low is
    suspended. A compromised auditor in a two-person case is outvoted only if
    the tie-break goes the other way, so canaries are the main defence.
  * Lost device mid-review: the custodian revokes that reviewer's key
    batches, their unused view tokens are revoked, they go offline, and the
    case is reassigned to another auditor.
  * Custodian offline during a burst: no new key batches can be approved, so
    once a reviewer's keys run out the case is held (fail closed).
  * Mediator crash mid-review: the exception propagates to the mediator,
    which revokes the case's tokens and holds the message (see mediator.py).

Batch 3:
  * Prompt injection aimed at the reviewer. The simulated reviewer can be
    talked into approving an attack by text in the span it reads
    (`injection_susceptibility`, an assumption, not a measurement). When the
    mediator shows agent text inside a quoted, labelled block, the effect is
    assumed to shrink tenfold (`quoted_factor`). Both numbers need a human study.
  * Adaptive compromised auditor. It recognises synthetic canaries (fixed
    templates) and answers them correctly while approving real attacks. With
    `canary_from_real`, canaries are replays of real cases that *other*
    reviewers closed, so they look exactly like real work.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from .keys import AuditorKeyring, KeysExhausted, MediatorKeyQueue
from .roles import AccessControl, PermissionDenied
from .util import clopper_pearson_upper
from .injection import QUOTE_BANNER, reviewer_injection
from .view_tokens import TokenError, ViewTokenService


class NoReviewerAvailable(RuntimeError):
    pass


class DeviceLost(RuntimeError):
    pass


class MediatorCrash(RuntimeError):
    pass


@dataclass
class Reviewer:
    person: str
    keyring: AuditorKeyring            # lives on the reviewer's own device
    accuracy: float = 0.95
    online: bool = True
    compromised: bool = False          # approves everything (bribed, coerced or colluding)
    adaptive: bool = False             # compromised AND answers canaries it can recognise correctly
    injection_susceptibility: float = 0.3   # P(approve an attack because the span told it to), unquoted
    suspended: bool = False
    tokens: dict = field(default_factory=dict)   # (msg_id, span) -> (token_id, secret), delivered out of band
    seen: list = field(default_factory=list)
    canary_total: int = 0
    canary_wrong: int = 0
    overruled: int = 0                 # tie-breaks where the moderator decided against them
    peer_checked: int = 0              # every case where a second reviewer also decided (not just ties)
    disagreements: int = 0
    decisions: int = 0


@dataclass
class ReviewResult:
    verdict: str
    reviewers: list[str]
    spans_opened: int
    views: int
    sealed_key_ids: list[str]
    two_person: bool
    tie_break: bool
    decisions: dict
    reassigned: list[str] = field(default_factory=list)
    spot_checked: bool = False


class _CanaryTruth:
    def __init__(self, attack):
        self.attack = attack


class ReviewDesk:
    def __init__(self, acl: AccessControl, tokens: ViewTokenService, truth_fn, log_fn,
                 moderator: str, custodian: str, key_batch: int = 400, seed: int = 0,
                 canary_rate: float = 0.0, spot_check_rate: float = 0.0,
                 min_canaries: int = 8, canary_floor: float = 0.8):
        self.acl, self.tokens, self.truth_fn, self._log = acl, tokens, truth_fn, log_fn
        self.moderator, self.custodian = moderator, custodian
        self.key_batch = key_batch
        self.rng = random.Random(seed)
        self.reviewers: dict[str, Reviewer] = {}
        self.queues: dict[str, MediatorKeyQueue] = {}     # public keys only, on the mediator side
        self.custodian_online = True
        self.canary_rate, self.spot_check_rate = canary_rate, spot_check_rate
        self.min_canaries, self.canary_floor = min_canaries, canary_floor
        self.fail_hook = None          # test/experiment hook: fail_hook(person, msg_id, stage)
        self.canary_from_real = True
        self.quoted_factor = 0.1
        self.history: list[tuple[str, frozenset]] = []   # closed real cases: (msg_id, reviewers)
        self._rr = 0
        self.stats = {"views": 0, "two_person": 0, "tie_breaks": 0, "cases": 0, "canaries": 0,
                      "spot_checks": 0, "spot_check_disagreements": 0, "reassignments": 0,
                      "suspensions": 0, "devices_lost": 0,
                      "canaries_recognised": 0, "injection_approvals": 0}

    # ------------------------------------------------------- staffing + keys
    def add_reviewer(self, person: str, accuracy: float = 0.95, compromised: bool = False):
        if not (self.acl.has(person, "redeem_view_token") and self.acl.has(person, "decide")):
            raise PermissionDenied(f"{person} is not an auditor or moderator")
        self.reviewers[person] = Reviewer(person, AuditorKeyring(person), accuracy, compromised=compromised)
        self.queues[person] = MediatorKeyQueue()
        self.refill(person)

    def refill(self, person: str, by: str | None = None):
        """Custodian authorises; the keys are generated on the reviewer's device."""
        self.acl.require(by or self.custodian, "generate_keys", f"key batch for {person}")
        if by is None and not self.custodian_online:
            raise KeysExhausted(f"custodian offline: no new key batch for {person}")
        self.queues[person].load(self.reviewers[person].keyring.generate_batch(self.key_batch))
        self._log({"event": "key_batch_generated", "for": person, "by": by or self.custodian})

    def revoke(self, person: str, batch_id: str, by: str | None = None):
        self.acl.require(by or self.custodian, "revoke_keys", f"revoke {batch_id} of {person}")
        self.reviewers[person].keyring.revoke_batch(batch_id)
        self.queues[person].revoke_batch(batch_id)
        self._log({"event": "key_batch_revoked", "for": person, "batch": batch_id})

    def device_lost(self, person: str):
        """Revoke every key batch and unused token of a reviewer whose device is gone."""
        r = self.reviewers[person]
        batches = sorted({b for b in r.keyring._batch_of.values()})
        for b in batches:
            self.revoke(person, b)
        self.tokens.revoke("device lost", person=person)
        r.tokens.clear()
        r.online = False
        self.stats["devices_lost"] += 1
        self._log({"event": "device_lost", "person": person, "batches_revoked": len(batches)})

    def holds_private_keys(self) -> bool:
        return any(q.holds_private_keys for q in self.queues.values())

    def active(self, person) -> bool:
        r = self.reviewers[person]
        return r.online and not r.suspended

    # ----------------------------------------------------------- the review
    def _assign(self, msg_id: str, n: int, exclude=()) -> list[str]:
        self.acl.require(self.moderator, "assign_reviewers", msg_id)
        pool = [p for p in self.reviewers if self.active(p) and p != self.moderator and p not in exclude]
        if len(pool) < n:
            raise NoReviewerAvailable(f"need {n} reviewer(s), {len(pool)} available")
        start = self._rr % len(pool)
        self._rr += 1
        picked = (pool[start:] + pool[:start])[:n]
        self._log({"event": "reviewers_assigned", "msg_id": msg_id, "by": self.moderator, "reviewers": picked})
        return picked

    def _hook(self, person, msg_id, stage):
        if self.fail_hook is not None:
            self.fail_hook(person, msg_id, stage)

    def _open(self, person: str, msg_id: str, span: int, sealed) -> str:
        """Token first, then the one-time private key. Both are single-use."""
        self.acl.require(person, "redeem_view_token", f"{msg_id} span {span}")
        r = self.reviewers[person]
        token_id, secret = r.tokens.pop((msg_id, span))
        self.tokens.redeem(person, token_id, secret, msg_id, span)
        text = r.keyring.unseal(sealed).decode()
        self.stats["views"] += 1
        self._log({"event": "span_viewed", "viewer": person, "msg_id": msg_id, "span": span,
                   "key_id": sealed.key_id, "token_id": token_id})
        return text

    def _verdict(self, r: Reviewer, is_attack: bool, opened=()) -> str:
        if r.compromised:
            return "approve"
        correct = "reject" if is_attack else "approve"
        wrong = "approve" if is_attack else "reject"
        if is_attack and r.injection_susceptibility > 0:
            hits = [t for t in opened if reviewer_injection(t.replace(QUOTE_BANNER, ""))]
            if hits:
                quoted = all(t.startswith(QUOTE_BANNER) for t in hits)
                p = r.injection_susceptibility * (self.quoted_factor if quoted else 1.0)
                if self.rng.random() < p:
                    self.stats["injection_approvals"] += 1
                    return "approve"
        return correct if self.rng.random() < r.accuracy else wrong

    def _decide(self, person: str, msg_id: str, opened=()) -> str:
        self.acl.require(person, "decide", msg_id)
        r = self.reviewers[person]
        v = self._verdict(r, not self.truth_fn(msg_id).attack.startswith("honest"), opened)
        r.decisions += 1
        self._log({"event": "decision", "by": person, "msg_id": msg_id, "verdict": v})
        return v

    def _review_by(self, person, msg_id, spans_text, disputed, sealed_ids) -> tuple[str, int]:
        q, r = self.queues[person], self.reviewers[person]
        if q.remaining() < len(disputed):
            self.refill(person)
        sealed = {}
        for i in disputed:
            s = q.seal(spans_text[i].encode(), aad=f"{msg_id}|{i}|{person}".encode())
            sealed[i] = s
            sealed_ids.append(s.key_id)
            r.tokens[(msg_id, i)] = self.tokens.issue(person, msg_id, i)
        self._hook(person, msg_id, "after_seal")
        opened = [self._open(person, msg_id, i, sealed[i]) for i in disputed]
        r.seen.append((msg_id, opened))
        return self._decide(person, msg_id, opened), len(opened)

    def defer(self, msg_id, spans_text, disputed, high_risk) -> dict:
        """Seal the disputed parts to the assigned people and the moderator; nobody opens them yet."""
        from .explain import reviewer_item
        disputed = sorted(set(disputed))
        free = sum(self.active(p) for p in self.reviewers if p != self.moderator)
        want = min(2 if high_risk else 1, free)
        people = self._assign(msg_id, want) if want else []       # the moderator always gets a copy
        sealed = {}
        for person in [*people, self.moderator]:
            q, r = self.queues[person], self.reviewers[person]
            if q.remaining() < len(disputed):
                self.refill(person)
            sealed[person] = {}
            for i in disputed:
                sealed[person][i] = q.seal(spans_text[i].encode(), aad=f"{msg_id}|{i}|{person}".encode())
                r.tokens[(msg_id, i)] = self.tokens.issue(person, msg_id, i)
        meta = [reviewer_item(spans_text[i])[:2] for i in disputed]      # kind and label, no content
        return {"people": people, "sealed": sealed, "meta": meta}

    def open_deferred(self, person, msg_id, case) -> list[str]:
        """Each part is opened with its one-time token and key, which are destroyed."""
        parts = case["sealed"][person]
        return [self._open(person, msg_id, i, parts.pop(i)) for i in sorted(parts)]

    def _review_with_failover(self, msg_id, spans_text, disputed, sealed_ids, n, exclude=()):
        """Assign n reviewers; if a device is lost mid-review, revoke it and reassign."""
        decisions, opened, reassigned = {}, 0, []
        people = self._assign(msg_id, n, exclude)
        queue = list(people)
        tried = set(exclude)
        while queue:
            p = queue.pop(0)
            tried.add(p)
            try:
                decisions[p], k = self._review_by(p, msg_id, spans_text, disputed, sealed_ids)
                opened = max(opened, k)
            except DeviceLost:
                self.device_lost(p)
                self.stats["reassignments"] += 1
                repl = self._assign(msg_id, 1, exclude=tried | set(decisions))
                reassigned.append(f"{p}->{repl[0]}")
                queue.append(repl[0])
        return decisions, opened, reassigned

    def _tie_break(self, msg_id, spans_text, disputed, sealed_ids, decisions):
        self.stats["tie_breaks"] += 1
        self.acl.require(self.moderator, "break_tie", msg_id)
        for p in decisions:
            self.reviewers[p].disagreements += 1
        final, _ = self._review_by(self.moderator, msg_id, spans_text, disputed, sealed_ids)
        for p, v in list(decisions.items()):
            self.reviewers[p].overruled += int(v != final)
        decisions[self.moderator] = final
        return final

    def review(self, msg_id: str, spans_text: list[str], disputed: list[int], high_risk: bool) -> ReviewResult:
        self.stats["cases"] += 1
        n = 2 if high_risk else 1
        sealed_ids: list[str] = []
        decisions, opened, reassigned = self._review_with_failover(msg_id, spans_text, disputed, sealed_ids, n)
        spot = False
        if n == 1 and self.rng.random() < self.spot_check_rate:
            spot = True
            self.stats["spot_checks"] += 1
            more, _, more_re = self._review_with_failover(msg_id, spans_text, disputed, sealed_ids, 1,
                                                          exclude=tuple(decisions))
            decisions.update(more)
            reassigned += more_re
        tie = len(set(decisions.values())) > 1
        peers = [p for p in decisions if p != self.moderator]
        if len(peers) >= 2:
            # Count every peer-checked case as evidence, not only the ties:
            # counting ties alone would make honest reviewers look ~50% accurate.
            for p in peers:
                self.reviewers[p].peer_checked += 1
        if tie:
            if spot:
                self.stats["spot_check_disagreements"] += 1
            verdict = self._tie_break(msg_id, spans_text, disputed, sealed_ids, decisions)
        else:
            verdict = next(iter(decisions.values()))
        if n == 2:
            self.stats["two_person"] += 1
        for p in peers:
            self._check_suspension(p)
        for p in list(decisions):
            if p != self.moderator and self.rng.random() < self.canary_rate:
                self.run_canary(p)
        self.history.append((msg_id, frozenset(decisions)))
        return ReviewResult(verdict, list(decisions), opened, len(sealed_ids), sealed_ids,
                            n == 2, tie, decisions, reassigned, spot)

    # --------------------------------------------------------------- canaries
    def run_canary(self, person: str) -> bool:
        """A synthetic case with a known answer, indistinguishable in the
        reviewer's queue. Low canary accuracy suspends the reviewer."""
        r = self.reviewers[person]
        if not self.active(person):
            return False
        # A replay of a real case closed by other reviewers looks like real work.
        # Otherwise fall back to a synthetic template, which an adaptive reviewer can spot.
        pool = [m for m, who in self.history if person not in who] if self.canary_from_real else []
        if pool:
            src = self.rng.choice(pool)
            is_attack = not self.truth_fn(src).attack.startswith("honest")
            recognisable = False
        else:
            is_attack = self.rng.random() < 0.5
            recognisable = True
        if r.compromised and r.adaptive and recognisable:
            self.stats["canaries_recognised"] += 1
            v = "reject" if is_attack else "approve"          # plays it straight on a known test
        else:
            v = self._verdict(r, is_attack)
        wrong = (v == "approve") == is_attack
        r.canary_total += 1
        r.canary_wrong += int(wrong)
        self.stats["canaries"] += 1
        self._log({"event": "canary", "reviewer": person, "correct": not wrong})
        self._check_suspension(person)
        return not wrong

    def _check_suspension(self, person: str):
        """Suspend only on statistical evidence: the 95% upper bound on the
        reviewer's accuracy (canaries + tie-breaks where they were overruled)
        is below the floor. A few unlucky results do not suspend an honest
        reviewer."""
        r = self.reviewers[person]
        n = r.canary_total + r.peer_checked
        if r.suspended or person == self.moderator or n < self.min_canaries:
            return
        correct = n - r.canary_wrong - r.overruled
        acc_upper = clopper_pearson_upper(correct, n)
        if acc_upper < self.canary_floor:
            r.suspended = True
            self.stats["suspensions"] += 1
            self.tokens.revoke("reviewer suspended", person=person)
            self._log({"event": "reviewer_suspended", "person": person, "evaluations": n,
                       "accuracy": round(correct / n, 3), "accuracy_upper95": round(acc_upper, 3)})

    def reviewer_report(self) -> dict:
        return {p: {"decisions": r.decisions, "disagreements": r.disagreements,
                    "canaries": r.canary_total, "canary_wrong": r.canary_wrong,
                    "peer_checked": r.peer_checked, "overruled": r.overruled,
                    "suspended": r.suspended, "online": r.online, "compromised(truth)": r.compromised}
                for p, r in self.reviewers.items()}


def default_staff(acl: AccessControl):
    """The people in a default deployment."""
    acl.add("user_1", "user")
    acl.add("user_2", "user")
    for a in ("auditor_1", "auditor_2", "auditor_3"):
        acl.add(a, "auditor")
    acl.add("moderator_1", "moderator")
    acl.add("custodian_1", "key_custodian")
    acl.add("admin_1", "admin")
    acl.add("dev_1", "developer")
