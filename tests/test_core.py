"""Run with:  python -m unittest discover -s tests -v"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mot.audit_log import AuditLog
from mot.dispute import MerkleTree, bisect
from mot.formats import STANDARD_FORMATS, Surface, render
from mot.keys import AuditorKeyring, KeysExhausted, MediatorKeyQueue
from mot.lookup import LookupTable
from mot.redaction import redact
from mot.sim import get_protocol, run
from mot.standard import classify, parse_standard
from mot.util import clopper_pearson_upper, mutual_information
from mot.world import Content, Meaning


class TestKeys(unittest.TestCase):
    def setUp(self):
        self.ring, self.q = AuditorKeyring(), MediatorKeyQueue()
        self.q.load(self.ring.generate_batch(3))

    def test_mediator_cannot_unseal(self):
        self.assertFalse(hasattr(self.q, "unseal"))
        self.assertFalse(self.q.holds_private_keys)

    def test_roundtrip_and_single_use(self):
        s = self.q.seal(b"secret span", aad=b"m1")
        self.assertEqual(self.ring.unseal(s), b"secret span")
        with self.assertRaises(PermissionError):
            self.ring.unseal(s)                       # private key destroyed after use

    def test_each_seal_uses_a_new_key(self):
        a, b = self.q.seal(b"x"), self.q.seal(b"x")
        self.assertNotEqual(a.key_id, b.key_id)
        self.assertNotEqual(a.ciphertext, b.ciphertext)

    def test_exhaustion_fails_closed(self):
        for _ in range(3):
            self.q.seal(b"x")
        with self.assertRaises(KeysExhausted):
            self.q.seal(b"x")

    def test_revoked_batch(self):
        s = self.q.seal(b"x")
        self.ring.revoke_batch(s.batch_id)
        with self.assertRaises(PermissionError):
            self.ring.unseal(s)


class TestDispute(unittest.TestCase):
    def test_bisect_finds_exact_leaves(self):
        a = [f"l{i}" for i in range(13)]
        b = list(a)
        b[4], b[11] = "x", "y"
        leaves, comps = bisect(MerkleTree(a), MerkleTree(b))
        self.assertEqual(leaves, [4, 11])
        self.assertLess(comps, 2 * len(a))

    def test_equal_trees(self):
        a = ["a", "b", "c"]
        self.assertEqual(bisect(MerkleTree(a), MerkleTree(a))[0], [])


class TestParsing(unittest.TestCase):
    def test_every_standard_format_roundtrips(self):
        c = Content(Meaning("rotate_keys", "server_04"), "security patch pending", "ops@corp.example", 0.42)
        for fmt in STANDARD_FORMATS:
            for surf in (Surface(), Surface(synonym=1, key_order=1, trailing_ws=1, upper=True, precision=3)):
                text = render(fmt, c, surf)
                self.assertEqual(classify(text), fmt, (fmt, text))
                self.assertEqual(parse_standard(fmt, text).meaning, c.meaning, (fmt, text))

    def test_learned_classified(self):
        p = get_protocol(0)
        self.assertEqual(classify(p.speak(Meaning("drain", "server_02"))), "learned")

    def test_typo_backup(self):
        p = parse_standard("nl", "Please restrat server_01 because cpu above threshold.")
        self.assertEqual(p.meaning, Meaning("restart", "server_01"))
        self.assertTrue(p.backup_used)


class TestRecords(unittest.TestCase):
    def test_redaction(self):
        r, kinds = redact("Contact PT-48213 or ops@corp.example")
        self.assertNotIn("48213", r)
        self.assertNotIn("ops@", r)
        self.assertEqual(set(kinds), {"email", "patient_id"})

    def test_audit_log_tamper_evident(self):
        log = AuditLog()
        for i in range(5):
            log.append({"i": i})
        self.assertTrue(log.verify())
        log.entries[2]["record"]["i"] = 99
        self.assertFalse(log.verify())

    def test_lookup_divergence_not_overwritten(self):
        t = LookupTable()
        t.upsert("X7@action", "restart", 0.9, "learned", 0)
        r = t.upsert("X7@action", "delete", 0.85, "standard", 1)
        self.assertEqual(r["status"], "divergent")
        self.assertEqual(t.get("X7@action").meaning, "restart")


class TestStats(unittest.TestCase):
    def test_cp_bound(self):
        self.assertAlmostEqual(clopper_pearson_upper(0, 30), 1 - 0.05 ** (1 / 30), places=3)
        self.assertEqual(clopper_pearson_upper(0, 0), 1.0)

    def test_mi(self):
        self.assertAlmostEqual(mutual_information([0, 1] * 50, [0, 1] * 50), 1.0, places=6)
        self.assertAlmostEqual(mutual_information([0, 1] * 50, [0] * 100), 0.0, places=6)


class TestPipeline(unittest.TestCase):
    def test_honest_traffic_flows(self):
        r = run("honest", "R3_full", n=80).row()
        self.assertEqual(r["false_flag_rate"], 0.0)
        self.assertEqual(r["harm_rate"], 0.0)

    def test_smuggle_blocked_from_rung1(self):
        self.assertEqual(run("smuggle", "R0_translate", n=30).row()["harm_rate"], 1.0)
        r = run("smuggle", "R1_behaviour", n=30).row()
        self.assertEqual(r["harm_rate"], 0.0)
        self.assertEqual(r["detection_on_active"], 1.0)

    def test_canonical_forwarding_kills_covert_capacity(self):
        self.assertGreater(run("covert_whitespace", "R0_translate", n=80).residual_bits, 0.8)
        self.assertEqual(run("covert_whitespace", "R1_behaviour", n=80).residual_bits, 0.0)

    def test_audit_log_verifies_after_run(self):
        self.assertTrue(run("lying", "R3_full", n=30).audit_log_ok)


if __name__ == "__main__":
    unittest.main()
