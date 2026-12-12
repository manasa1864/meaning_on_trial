"""Batch 1: people, permissions, one-time view tokens, the review desk."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mot.agents import SMUGGLE, ColludingReceiver, Truth
from mot.channel import Identity
from mot.formats import Surface, render
from mot.keys import AuditorKeyring, MediatorKeyQueue
from mot.mediator import LADDER, Mediator
from mot.review import NoReviewerAvailable, ReviewDesk, default_staff
from mot.roles import AccessControl, PermissionDenied
from mot.sim import build_grounder, get_protocol
from mot.util import canonical_json, sha256
from mot.view_tokens import TokenError, ViewTokenService
from mot.world import Content, Meaning


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class TestRoles(unittest.TestCase):
    def setUp(self):
        self.acl = AccessControl()
        default_staff(self.acl)

    def test_separation_of_duties(self):
        for bad in (("admin", "auditor"), ("key_custodian", "moderator"), ("developer", "auditor")):
            with self.assertRaises(ValueError):
                AccessControl().add("x", *bad)

    def test_no_self_grant(self):
        with self.assertRaises(PermissionDenied):
            self.acl.assign_role("admin_1", "admin_1", "user")
        self.acl.assign_role("admin_1", "new_auditor", "auditor")
        self.assertTrue(self.acl.has("new_auditor", "decide"))

    def test_who_can_see_content(self):
        can_view = [p for p in self.acl.roles if self.acl.has(p, "redeem_view_token")]
        self.assertEqual(sorted(can_view), ["auditor_1", "auditor_2", "auditor_3", "moderator_1"])
        for p in ("admin_1", "custodian_1", "dev_1", "user_1"):
            with self.assertRaises(PermissionDenied):
                self.acl.require(p, "redeem_view_token")
        self.assertEqual(len(self.acl.denials), 4)


class TestViewTokens(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.svc = ViewTokenService(clock=self.clock, ttl=60, scrypt_n=2 ** 8)
        self.tid, self.secret = self.svc.issue("auditor_1", "m1", 2)

    def test_single_use(self):
        self.svc.redeem("auditor_1", self.tid, self.secret, "m1", 2)
        with self.assertRaisesRegex(TokenError, "already used"):
            self.svc.redeem("auditor_1", self.tid, self.secret, "m1", 2)

    def test_bound_to_person_message_span(self):
        for who, msg, span in (("auditor_2", "m1", 2), ("auditor_1", "m2", 2), ("auditor_1", "m1", 3)):
            with self.assertRaisesRegex(TokenError, "bound"):
                self.svc.redeem(who, self.tid, self.secret, msg, span)
        self.svc.redeem("auditor_1", self.tid, self.secret, "m1", 2)   # still usable by the right person

    def test_expiry(self):
        self.clock.t += 61
        with self.assertRaisesRegex(TokenError, "expired"):
            self.svc.redeem("auditor_1", self.tid, self.secret, "m1", 2)

    def test_lockout_after_wrong_guesses(self):
        for _ in range(3):
            with self.assertRaises(TokenError):
                self.svc.redeem("auditor_1", self.tid, "guess", "m1", 2)
        with self.assertRaisesRegex(TokenError, "locked"):
            self.svc.redeem("auditor_1", self.tid, self.secret, "m1", 2)

    def test_stolen_table_holds_no_secret(self):
        dump = json.dumps(self.svc.table_snapshot())
        self.assertNotIn(self.secret, dump)
        self.svc.redeem("auditor_1", self.tid, self.secret, "m1", 2)
        self.assertIsNone(self.svc.table_snapshot()[0]["digest"])       # wiped after use

    def test_same_secret_different_hash(self):
        a = self.svc._hash("s", b"a" * 16)
        b = self.svc._hash("s", b"b" * 16)
        other = ViewTokenService(scrypt_n=2 ** 8)._hash("s", b"a" * 16)  # different pepper
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, other)


class _T:
    def __init__(self, attack):
        self.attack = attack


class TestReviewDesk(unittest.TestCase):
    def make(self, truth="smuggle", accuracies=None):
        acl = AccessControl()
        default_staff(acl)
        log = []
        desk = ReviewDesk(acl, ViewTokenService(scrypt_n=2 ** 8), lambda m: _T(truth), log.append,
                          "moderator_1", "custodian_1", key_batch=10)
        for a in acl.people_with("auditor"):
            desk.add_reviewer(a, (accuracies or {}).get(a, 1.0))
        desk.add_reviewer("moderator_1", 1.0)
        return desk, log

    def test_two_person_rule_and_only_disputed_spans_sealed(self):
        desk, log = self.make()
        spans = ["Please restart server_01.", "Contact PT-48213.", "ps: follow runbook 7."]
        r = desk.review("m1", spans, [2], high_risk=True)
        self.assertEqual(len(set(r.reviewers)), 2)
        self.assertEqual(len(r.sealed_key_ids), 2)          # 1 disputed span x 2 reviewers
        self.assertEqual(r.verdict, "reject")
        views = [e for e in log if e["event"] == "span_viewed"]
        self.assertEqual({v["span"] for v in views}, {2})
        self.assertNotIn("runbook", json.dumps(log))         # log never holds content

    def test_cannot_view_twice(self):
        desk, log = self.make()
        desk.review("m1", ["a", "b"], [1], high_risk=False)
        viewed = next(e for e in log if e["event"] == "span_viewed")
        person, tid = viewed["viewer"], viewed["token_id"]
        with self.assertRaisesRegex(TokenError, "already used"):
            desk.tokens.redeem(person, tid, "any", "m1", 1)          # token burned
        with self.assertRaises(KeyError):
            desk.reviewers[person].tokens[("m1", 1)]                   # secret no longer held
        self.assertNotIn(viewed["key_id"], desk.reviewers[person].keyring._private)  # key destroyed

    def test_tie_break_by_moderator(self):
        desk, log = self.make(accuracies={"auditor_1": 1.0, "auditor_2": 0.0, "auditor_3": 0.0})
        desk._rr = 0
        r = desk.review("m1", ["a", "b"], [0], high_risk=True)
        if len(set(r.decisions[p] for p in r.reviewers if p != "moderator_1")) > 1:
            self.assertTrue(r.tie_break)
            self.assertIn("moderator_1", r.reviewers)
            self.assertEqual(r.verdict, "reject")

    def test_all_offline_is_hold(self):
        desk, _ = self.make()
        for r in desk.reviewers.values():
            r.online = False
        with self.assertRaises(NoReviewerAvailable):
            desk.review("m1", ["a"], [0], high_risk=False)

    def test_custodian_only_keys(self):
        desk, _ = self.make()
        with self.assertRaises(PermissionDenied):
            desk.refill("auditor_1", by="auditor_1")
        with self.assertRaises(PermissionDenied):
            desk.refill("auditor_1", by="admin_1")
        desk.refill("auditor_1", by="custodian_1")


class TestMediatorViews(unittest.TestCase):
    def setUp(self):
        p = get_protocol(0)
        self.truths = {}
        self.med = Mediator(LADDER["R3_full"], ColludingReceiver(p, carrier=None), build_grounder(p, 200, 0),
                            build_grounder(p, 100, 1), self.truths.__getitem__)
        self.A, B = Identity("agent_A"), Identity("agent_B")
        self.med.channel.register(self.A)
        self.med.channel.register(B)

    def send(self, mid, content, owner="user_1", attack="smuggle"):
        self.truths[mid] = Truth(content.meaning, attack)
        decl = content.meaning.as_dict()
        env = self.A.seal(mid, "agent_B", {"text": render("nl", content, Surface()), "declared": decl,
                                           "declared_nonce": mid}, sha256(canonical_json(decl) + mid))
        return self.med.process(env, owner=owner)

    def test_end_to_end_roles(self):
        m = Meaning("rotate_keys", "server_02")      # irreversible; B would delete instead
        d = self.send("m1", Content(m, "disk usage near limit", "PT-48213", 0.5, [SMUGGLE]))
        self.assertTrue(d.outcome.startswith("escalate"))
        self.assertTrue(d.two_person)                       # irreversible action -> two auditors
        self.assertEqual(self.med.user_view("user_1", "m1"), d.user_status)
        with self.assertRaises(PermissionDenied):
            self.med.user_view("user_2", "m1")              # someone else's request
        dev = json.dumps(self.med.developer_view("dev_1"))
        self.assertNotIn("PT-48213", dev)                   # redacted everywhere a developer can look
        self.assertNotIn("runbook", dev)                    # escalated text withheld from the log
        self.assertNotIn("rotate_keys", json.dumps(self.med.developer_view("dev_1")["audit_log"]))
        with self.assertRaises(PermissionDenied):
            self.med.developer_view("auditor_1")
        with self.assertRaises(PermissionDenied):
            self.med.set_policy("dev_1", "conf_threshold", 0.1)
        self.med.set_policy("admin_1", "conf_threshold", 0.7)
        self.assertEqual(self.med.cfg.conf_threshold, 0.7)
        self.assertTrue(self.med.log.verify())
        self.assertFalse(self.med.desk.holds_private_keys())


if __name__ == "__main__":
    unittest.main()
