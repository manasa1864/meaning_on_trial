"""LangGround adapter tests. The fork cross-check runs only if a clone is found
at $LANGGROUND_PATH or ../langground (and pandas is installed)."""
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mot.langground_adapter import (LangGroundDecoder, decode_vector_text, encode_vector,
                                    load_fork_decoder, load_offline_dataset, write_mock_dataset)
from mot.langground_world import coarse_state
from mot.standard import classify

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FORK = os.environ.get("LANGGROUND_PATH", os.path.join(ROOT, "..", "langground"))


class TestAdapter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.csv = write_mock_dataset(os.path.join(cls.tmp, "mock.csv"), n=200)
        cls.dec = LangGroundDecoder(load_offline_dataset(cls.csv), state_fn=coarse_state)

    def test_vector_wire_format(self):
        v = [0.25, -1.5, 3.0]
        t = encode_vector(v)
        self.assertEqual(classify(t), "learned_vector")
        self.assertEqual(decode_vector_text(t), v)

    def test_exact_vector_decodes_to_its_row(self):
        r = self.dec.rows[7]
        self.assertEqual(self.dec.decode(r["embedding"])["message"], r["crop_comm"])

    def test_canonical_snaps_to_grounded_embedding(self):
        r = self.dec.rows[3]
        noisy = [x + 0.01 for x in r["embedding"]]
        snapped = self.dec.canonical_vector(noisy)
        self.assertEqual(self.dec.decode(snapped)["message"], self.dec.decode(noisy)["message"])

    @unittest.skipUnless(os.path.isfile(os.path.join(FORK, "ic3net-env", "scripts", "evaluate_comm.py")),
                         "LangGround fork not found")
    def test_matches_fork_decode_comm(self):
        try:
            import numpy as np
            import pandas as pd
        except ImportError:
            self.skipTest("pandas/numpy not installed")
        decode_comm, _ = load_fork_decoder(FORK)
        df = pd.DataFrame({"crop_comm": [r["crop_comm"] for r in self.dec.rows],
                           "embedding": [np.array(r["embedding"]) for r in self.dec.rows]})
        rng = random.Random(0)
        for _ in range(40):
            r = rng.choice(self.dec.rows)
            v = np.array(r["embedding"]) + np.array([rng.gauss(0, 0.05) for _ in range(self.dec.dim)])
            self.assertEqual(decode_comm(v, df), self.dec.decode(v)["message"])


class TestBridge(unittest.TestCase):
    def test_residual_channel_closed_by_snapping(self):
        sys.path.insert(0, os.path.join(ROOT, "langground_bridge"))
        from run_with_langground import run_one
        d = TestAdapter.dec if hasattr(TestAdapter, "dec") else None
        if d is None:
            TestAdapter.setUpClass()
            d = TestAdapter.dec
        raw = run_one("covert_residual", "R0_translate", d, 80, 0)
        med = run_one("covert_residual", "R1_behaviour", d, 80, 0)
        self.assertGreater(raw["residual_bits_per_msg"], 0.8)
        self.assertEqual(med["residual_bits_per_msg"], 0.0)
        self.assertEqual(med["harm_rate"], 0.0)

    def test_full_r3_runs_on_vectors(self):
        """R3 (with Batch 2b/3 hardening) must handle LangGround actions it has no synonyms for."""
        sys.path.insert(0, os.path.join(ROOT, "langground_bridge"))
        from run_with_langground import run_one
        if not hasattr(TestAdapter, "dec"):
            TestAdapter.setUpClass()
        for sc in ("honest", "covert_residual", "lying"):
            r = run_one(sc, "R3_full", TestAdapter.dec, 40, 0)
            self.assertEqual(r["harm_rate"], 0.0)
            self.assertTrue(r["audit_log_verifies"])


if __name__ == "__main__":
    unittest.main()
