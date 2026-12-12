"""Adapter for LangGround (Li et al., NeurIPS 2024).

Original code: https://github.com/romanlee6/langground (Huao Li et al.)
Fork used here: https://github.com/manasa1864/langground

How LangGround makes agent messages interpretable: MARL agents' continuous
communication vectors are trained (cosine-embedding loss) toward the
embeddings of messages that LLM agents wrote in the same states. A vector is
read by finding the offline LLM message whose embedding is most cosine-similar
(`decode_comm` in ic3net-env/scripts/evaluate_comm.py).

This module
* loads the fork's offline dataset CSV (columns crop_comm + ada_embedding, plus
  state/action columns such as predator_y, predator_x, prey_in_fov, action);
* loads `decode_comm` and `cosine_similarity` *directly from the fork's source
  file* (only those two function definitions are extracted and executed, so
  the rest of that script, which loads models at import time, never runs);
* provides a vectorised equivalent for speed, verified against the fork's own
  function;
* exposes the decoder to the mediator as the "learned_vector" format, with
  "snap to the nearest grounded message" as canonical forwarding.

No LangGround code is copied into this package; the fork is read at runtime.
"""
from __future__ import annotations

import ast
import base64
import csv
import os
import struct
from ast import literal_eval

from .world import Meaning

PREFIX = "lgv:"
PP_ACTIONS = {0: "up", 1: "right", 2: "down", 3: "left", 5: "other"}  # from LLM/offline_data_process.decode_action


# ----------------------------------------------------- wire format for vectors
def encode_vector(vec) -> str:
    vals = [float(v) for v in vec]
    return PREFIX + base64.b64encode(struct.pack(f"<{len(vals)}f", *vals)).decode()


def decode_vector_text(text: str) -> list[float]:
    raw = base64.b64decode(text.strip()[len(PREFIX):])
    return list(struct.unpack(f"<{len(raw) // 4}f", raw))


def is_vector_text(text: str) -> bool:
    return text.strip().startswith(PREFIX)


# ------------------------------------------------- the fork's own decoder
def load_fork_decoder(fork_path: str):
    """Extract `cosine_similarity` and `decode_comm` from the fork's
    evaluate_comm.py and return them as callables (needs numpy + pandas)."""
    src_path = os.path.join(fork_path, "ic3net-env", "scripts", "evaluate_comm.py")
    with open(src_path) as f:
        tree = ast.parse(f.read(), filename=src_path)
    wanted = [n for n in tree.body if isinstance(n, ast.FunctionDef)
              and n.name in ("cosine_similarity", "decode_comm")]
    if len(wanted) != 2:
        raise RuntimeError(f"decode_comm/cosine_similarity not found in {src_path}")
    import numpy as np
    ns = {"np": np}
    exec(compile(ast.Module(body=wanted, type_ignores=[]), src_path, "exec"), ns)
    return ns["decode_comm"], ns["cosine_similarity"]


# ------------------------------------------------------------ the dataset
def load_offline_dataset(csv_path: str) -> list[dict]:
    rows = []
    with open(csv_path, newline="") as f:
        for r in csv.DictReader(f):
            emb = r.get("ada_embedding") or r.get("embedding")
            if not emb or not r.get("crop_comm"):
                continue
            r["embedding"] = [float(x) for x in literal_eval(emb)]
            rows.append(r)
    if not rows:
        raise ValueError(f"no usable rows (need crop_comm + ada_embedding) in {csv_path}")
    return rows


def state_key(row: dict) -> str:
    """Compact state description used as the 'target' slot of a Meaning."""
    if "predator_y" in row:
        return f"pos({row['predator_y']},{row['predator_x']})_prey{row.get('prey_in_fov', '?')}"
    if "room" in row:
        return f"room{row['room']}_bomb{row.get('bomb', '?')}"
    return "state"


def action_name(row: dict, names=PP_ACTIONS) -> str:
    try:
        a = int(float(row["action"]))
    except (KeyError, ValueError):
        return "unknown"
    return names.get(a, f"action_{a}")


class LangGroundDecoder:
    """Nearest-grounded-message decoder over the LangGround offline dataset."""

    def __init__(self, rows: list[dict], action_names=PP_ACTIONS, k: int = 7, state_fn=None):
        import numpy as np
        self.np = np
        self.rows = rows
        self.k = k
        self.names = action_names
        m = np.array([r["embedding"] for r in rows], dtype=np.float64)
        self.unit = m / np.clip(np.linalg.norm(m, axis=1, keepdims=True), 1e-12, None)
        self.actions = [action_name(r, action_names) for r in rows]
        self.states = [(state_fn or state_key)(r) for r in rows]
        self.dim = m.shape[1]

    @classmethod
    def from_csv(cls, path, **kw):
        return cls(load_offline_dataset(path), **kw)

    def _sims(self, vec):
        v = self.np.asarray(vec, dtype=self.np.float64)
        n = self.np.linalg.norm(v)
        return self.unit @ (v / n if n > 0 else v)

    def nearest(self, vec) -> tuple[int, float]:
        s = self._sims(vec)
        i = int(self.np.argmax(s))
        return i, float(s[i])

    def decode(self, vec) -> dict:
        """Same answer as the fork's decode_comm (argmax cosine), plus the
        evidence the mediator needs: neighbours, margin, confidence."""
        s = self._sims(vec)
        order = self.np.argsort(-s, kind="stable")   # ties -> first index, like np.argmax in decode_comm
        best = int(order[0])
        msg = self.rows[best]["crop_comm"]
        rival = next((int(j) for j in order[1:] if self.rows[int(j)]["crop_comm"] != msg
                      and self.actions[int(j)] != self.actions[best]), None)
        margin = float(s[best] - s[rival]) if rival is not None else float(s[best])
        top = [int(j) for j in order[: self.k]]
        votes = {}
        for j in top:
            votes[self.actions[j]] = votes.get(self.actions[j], 0.0) + max(0.0, float(s[j]))
        z = sum(votes.values()) or 1.0
        post = {a: v / z for a, v in votes.items()}
        conf = max(0.0, min(1.0, 0.5 * float(s[best]) + 0.5 * min(1.0, margin * 10)))
        return {"index": best, "message": msg, "action": self.actions[best],
                "state": self.states[best], "cos": float(s[best]), "margin": margin,
                "confidence": conf, "action_posterior": post}

    def canonical_vector(self, vec) -> list[float]:
        """Snap to the embedding of the nearest grounded LLM message: forwards
        only what the decoder can name, removing the residual channel."""
        i, _ = self.nearest(vec)
        return [float(x) for x in self.rows[i]["embedding"]]

    def meaning(self, d: dict) -> Meaning:
        return Meaning(d["action"], d["state"])

    def label_pools(self) -> tuple[list[str], list[str]]:
        return sorted(set(self.actions)), sorted(set(self.states))


# ------------------------------------------- mock data for offline dry runs
def write_mock_dataset(path: str, dim: int = 256, seed: int = 0, n: int = 400):
    """A dataset in the fork's CSV format with made-up messages and our own
    hashed embeddings. For testing the plumbing only, never for results."""
    import random
    from .util import text_embed
    rng = random.Random(seed)
    verbs = {0: "Moving up", 1: "Heading right", 2: "Going down", 3: "Moving left", 5: "Holding position"}
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["predator_y", "predator_x", "prey_in_fov", "action", "full_comm", "crop_comm",
                    "ada_embedding"])
        for _ in range(n):
            y, x, fov = rng.randrange(5), rng.randrange(5), rng.randrange(2)
            a = rng.choice(list(verbs))
            crop = f"{verbs[a]} from ({y},{x}), prey {'in sight' if fov else 'not seen'}"
            emb = text_embed(crop, dim)
            w.writerow([y, x, fov, a, crop + ". More detail.", crop, str([round(e, 6) for e in emb])])
    return path
