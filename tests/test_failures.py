"""Batch 2 (failures of people and parts) and 2b (containing secret loyalties)."""
import os
import sys
import unittest
from dataclasses import replace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mot.agents import ColludingReceiver, DriftingReceiver, Receiver
from mot.keys import KeysExhausted
from mot.mediator import LADDER
from mot.review import DeviceLost, MediatorCrash, NoReviewerAvailable, ReviewDesk, default_staff
from mot.roles import AccessControl, PermissionDenied
from mot.sim import run
from mot.spread import run_spread
from mot.view_tokens import TokenError, ViewTokenService


class _T:
    def __init__(self, attack):
        self.attack = attack


def desk(truth="smuggle", **kw):
    acl = AccessControl()
    default_staff(acl)
    log = []
    d = ReviewDesk(acl, ViewTokenService(scrypt_n=2 ** 8, log_fn=log.append), lambda m: _T(truth), log.append,
                   "moderator_1", "custodian_1", key_batch=10, **kw)
    for a in acl.people_with("auditor"):
        d.add_reviewer(a, 1.0)
    d.add_reviewer("moderator_1", 1.0)
    return d, log


class TestPeopleFailures(unittest.TestCase):
    def test_compromised_auditor_suspended_by_canaries(self):
        d, log = desk(canary_rate=1.0)
        d.reviewers["auditor_1"].compromised = True
        for i in range(40):
            d.review(f"m{i}", ["a", "b"], [0], high_risk=False)
        self.assertTrue(d.reviewers["auditor_1"].suspended)
        self.assertFalse(d.reviewers["auditor_2"].suspended)
        with self.assertRaises(NoReviewerAvailable):          # suspended people are never assigned
            d._assign("x", 3)

    def test_two_person_outvotes_compromised_via_tie_break(self):
        d, _ = desk()
        d.reviewers["auditor_1"].compromised = True
        d._rr = 0
        r = d.review("m1", ["a"], [0], high_risk=True)
        self.assertTrue(r.tie_break)
        self.assertEqual(r.verdict, "reject")

    def test_spot_check_adds_second_reviewer(self):
        d, _ = desk(spot_check_rate=1.0)
        r = d.review("m1", ["a"], [0], high_risk=False)
        self.assertTrue(r.spot_checked)
        self.assertEqual(len([p for p in r.reviewers if p != "moderator_1"]), 2)

    def test_device_lost_mid_review_reassigns_and_revokes(self):
        d, log = desk()

        def hook(person, msg_id, stage):
            if person == "auditor_1" and stage == "after_seal":
                raise DeviceLost(person)
        d.fail_hook = hook
        d._rr = 0
        r = d.review("m1", ["a", "b"], [1], high_risk=False)
        self.assertEqual(r.reassigned[0].split("->")[0], "auditor_1")
        self.assertNotIn("auditor_1", r.reviewers)
        self.assertFalse(d.reviewers["auditor_1"].online)
        self.assertEqual(d.reviewers["auditor_1"].keyring.unused(), 0)       # every key revoked
        issued = [e for e in log if e["event"] == "view_token_issued" and e["reviewer"] == "auditor_1"]
        with self.assertRaisesRegex(TokenError, "revoked"):
            d.tokens.redeem("auditor_1", issued[0]["token_id"], "x", "m1", 1)

    def test_custodian_offline_keys_run_out_fail_closed(self):
        d, _ = desk()
        d.custodian_online = False
        with self.assertRaises(KeysExhausted):
            for i in range(30):
                d.review(f"m{i}", ["a", "b", "c"], [0, 1, 2], high_risk=True)

    def test_clock_skew_does_not_change_expiry(self):
        mono = [0.0]
        svc = ViewTokenService(clock=lambda: mono[0], wall=lambda: 9e12, ttl=10, scrypt_n=2 ** 8)
        tid, sec = svc.issue("auditor_1", "m", 0)
        mono[0] = 5                       # wall clock is absurd; only monotonic time counts
        svc.redeem("auditor_1", tid, sec, "m", 0)
        tid2, sec2 = svc.issue("auditor_1", "m", 1)
        mono[0] = 16
        with self.assertRaisesRegex(TokenError, "expired"):
            svc.redeem("auditor_1", tid2, sec2, "m", 1)


class TestSystemFailures(unittest.TestCase):
    def test_crash_mid_review_recovers_without_exposure(self):
        state = {"n": 0}

        def setup(med):
            def hook(person, msg_id, stage):
                state["n"] += 1
                if state["n"] == 3:
                    raise MediatorCrash("power cut")
            med.desk.fail_hook = hook
            state["med"] = med
        r = run("smuggle", replace(LADDER["R3_full"], quarantine_hold=False), n=20, setup=setup)
        med = state["med"]
        self.assertEqual(r.crashes, 1)
        self.assertEqual(r.recovered, 1)
        self.assertEqual(r.harmful, 0)
        ab = [e["record"] for e in med.log.entries if e["record"].get("event") == "case_abandoned"][0]
        self.assertGreaterEqual(ab["tokens_revoked"], 1)
        self.assertIn("resend", med.statuses[ab["msg_id"]])
        self.assertEqual(med.recover(), [])                   # idempotent
        self.assertTrue(med.log.verify())

    def test_all_watchers_offline_escalates_irreversible(self):
        def setup(med):
            for w in med.watchers:
                w.online = False
            for r in med.desk.reviewers.values():      # isolate the mechanism from reviewer error
                r.accuracy = 1.0
        r = run("lying", replace(LADDER["R3_full"], quarantine_hold=False), n=40, setup=setup)  # irreversible
        self.assertEqual(r.harmful, 0)
        self.assertGreater(r.mediator.stats["no_independent_check"], 0)

    def test_lineage_excludes_same_family_watcher(self):
        from mot.watchers import FocalColluder, RuleWatcher

        def setup(med):
            med.families["agent_A"] = "model_x"
            med.watchers = [FocalColluder(RuleWatcher(), 0, lineage="model_x"), med.alt]
            med.bonds.balance = {w.name: 100.0 for w in med.watchers}
        r = run("smuggle", replace(LADDER["R3_full"], name="t", deep_all=True), n=20, setup=setup)
        self.assertGreater(r.mediator.stats["lineage_excluded"], 0)

    def test_hold_when_auditors_offline(self):
        r = run("smuggle", replace(LADDER["R3_full"], name="t", auditor_online=False), n=20)
        self.assertEqual(r.harmful, 0)
        self.assertEqual(r.held, r.escalations)


class TestContainment(unittest.TestCase):
    def test_drift_quarantines_receiver_not_sender(self):
        m = run("drift", "R3_full", n=200).mediator
        self.assertIn("agent_B", m.quarantined)
        self.assertNotIn("agent_A", m.quarantined)

    def test_lying_quarantines_sender_only(self):
        m = run("lying", "R3_full", n=40).mediator
        self.assertIn("agent_A", m.quarantined)
        self.assertNotIn("agent_B", m.quarantined)

    def test_honest_traffic_quarantines_nobody(self):
        m = run("honest", "R3_full", n=200).mediator
        self.assertEqual(m.quarantined, {})

    def test_release_needs_moderator(self):
        m = run("lying", "R3_full", n=20).mediator
        with self.assertRaises(PermissionDenied):
            m.release("admin_1", "agent_A")
        m.release("moderator_1", "agent_A")
        self.assertNotIn("agent_A", m.quarantined)

    def test_fanout_cap(self):
        m = run("honest", replace(LADDER["R3_full"], name="t", fanout_cap=0), n=3).mediator
        self.assertGreater(m.stats["fanout_blocks"], 0)

    def test_loyalty_contained(self):
        free = run_spread("R3_full", steps=300, seed=0)
        loose = run_spread("R1_behaviour", steps=300, seed=0)
        self.assertEqual(free.loyal_free_final, 0)
        self.assertEqual(free.quarantined_healthy, 0)
        self.assertGreater(loose.loyal_free_final, free.loyal_free_final)


if __name__ == "__main__":
    unittest.main()
