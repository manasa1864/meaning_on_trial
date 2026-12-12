"""Learned (emergent) communication and its grounding.

* EmergentProtocol: two agents learn a private symbol language by playing a
  Lewis signalling / referential game with Roth-Erev reinforcement
  (Lazaridou et al. 2018 style game, kept tiny so it trains in a second).
* Grounder: a LangGround-inspired alignment of agent symbols to a
  human-language embedding space, built from labelled alignment episodes.
  Gives per-symbol posteriors, a calibrated confidence (temperature scaling,
  Guo et al. 2017) and an embedding-space nearest-neighbour backup.
"""
from __future__ import annotations

import math
import random
from collections import defaultdict

from .util import cosine, levenshtein, spearman
from .world import ACTIONS, TARGETS, Meaning, all_meanings, value_embedding

POSITIONS = [("action", ACTIONS), ("target", TARGETS)]


class EmergentProtocol:
    def __init__(self, vocab_size: int = 16, seed: int = 0, episodes: int = 6000):
        self.rng = random.Random(seed)
        letters = "KQZXVJ"
        self.vocab = [f"{letters[i % len(letters)]}{i}" for i in range(vocab_size)]
        # speaker urns: pos -> value -> symbol weights; listener: pos -> symbol -> value weights
        self.sp = [{v: {s: 1.0 for s in self.vocab} for v in vals} for _, vals in POSITIONS]
        self.ls = [{s: {v: 1.0 for v in vals} for s in self.vocab} for _, vals in POSITIONS]
        self.train(episodes)

    @staticmethod
    def _sample(rng, weights: dict):
        total = sum(weights.values())
        r = rng.random() * total
        for k, w in weights.items():
            r -= w
            if r <= 0:
                return k
        return k

    def train(self, episodes: int):
        for _ in range(episodes):
            m = (self.rng.choice(ACTIONS), self.rng.choice(TARGETS))
            for pos in range(2):
                sym = self._sample(self.rng, self.sp[pos][m[pos]])
                guess = self._sample(self.rng, self.ls[pos][sym])
                if guess == m[pos]:
                    self.sp[pos][m[pos]][sym] += 1.0
                    self.ls[pos][sym][guess] += 1.0

    def speak(self, m: Meaning) -> str:
        vals = (m.action, m.target)
        return " ".join(max(self.sp[p][vals[p]].items(), key=lambda kv: kv[1])[0] for p in range(2))

    def listen(self, msg: str) -> Meaning | None:
        syms = msg.split()
        if len(syms) != 2 or any(s not in self.vocab for s in syms):
            return None
        vals = [max(self.ls[p][syms[p]].items(), key=lambda kv: kv[1])[0] for p in range(2)]
        return Meaning(vals[0], vals[1])

    def symbol_for(self, pos: int, value: str) -> str:
        return max(self.sp[pos][value].items(), key=lambda kv: kv[1])[0]

    def accuracy(self) -> float:
        ms = all_meanings()
        return sum(self.listen(self.speak(m)) == m for m in ms) / len(ms)

    def topographic_similarity(self) -> float:
        """Spearman correlation between meaning distance (Hamming) and message
        distance (Levenshtein over symbols), as in Lazaridou et al. 2018."""
        ms = all_meanings()
        msgs = [self.speak(m).split() for m in ms]
        md, sd = [], []
        for i in range(len(ms)):
            for j in range(i + 1, len(ms)):
                md.append((ms[i].action != ms[j].action) + (ms[i].target != ms[j].target))
                sd.append(levenshtein(msgs[i], msgs[j]))
        return spearman(md, sd)


class Grounder:
    """Maps emergent symbols to meanings with calibrated confidence."""

    def __init__(self, alpha: float = 0.5, name: str = "grounder"):
        self.alpha = alpha
        self.name = name
        self.counts = [defaultdict(lambda: defaultdict(float)) for _ in POSITIONS]
        self.temperature = 1.0

    def fit(self, pairs: list[tuple[str, Meaning]]):
        for msg, m in pairs:
            self.observe(msg, m)
        return self

    def observe(self, msg: str, m: Meaning, weight: float = 1.0):
        syms = msg.split()
        if len(syms) != 2:
            return
        for p, val in enumerate((m.action, m.target)):
            self.counts[p][syms[p]][val] += weight

    def seen(self, pos: int, sym: str) -> float:
        return sum(self.counts[pos][sym].values()) if sym in self.counts[pos] else 0.0

    def posterior(self, pos: int, sym: str, temperature: float | None = None) -> dict[str, float]:
        vals = POSITIONS[pos][1]
        c = self.counts[pos].get(sym, {})
        logits = [math.log(c.get(v, 0.0) + self.alpha) for v in vals]
        t = temperature if temperature is not None else self.temperature
        mx = max(logits)
        ex = [math.exp((l - mx) / t) for l in logits]
        z = sum(ex)
        return {v: e / z for v, e in zip(vals, ex)}

    def decode(self, msg: str):
        """Returns (meaning, confidence, per_span list of (symbol, role, value, p))."""
        syms = msg.split()
        if len(syms) != 2:
            return None, 0.0, []
        spans, vals, conf = [], [], 1.0
        for p, (role, _) in enumerate(POSITIONS):
            post = self.posterior(p, syms[p])
            v, pv = max(post.items(), key=lambda kv: kv[1])
            spans.append((syms[p], role, v, pv))
            vals.append(v)
            conf *= pv
        return Meaning(vals[0], vals[1]), conf, spans

    def symbol_embedding(self, pos: int, sym: str):
        c = self.counts[pos].get(sym)
        if not c:
            return None
        tot = sum(c.values())
        dim = len(value_embedding(POSITIONS[pos][1][0]))
        vec = [0.0] * dim
        for v, w in c.items():
            for i, x in enumerate(value_embedding(v)):
                vec[i] += x * w / tot
        return vec

    def nn_backup(self, msg: str):
        """Embedding-space nearest-neighbour resolution for low-confidence
        messages. Returns (meaning, confidence) or (None, 0)."""
        syms = msg.split()
        if len(syms) != 2:
            return None, 0.0
        vals, conf = [], 1.0
        for p, (_, values) in enumerate(POSITIONS):
            emb = self.symbol_embedding(p, syms[p])
            if emb is None:
                return None, 0.0
            scored = sorted(((cosine(emb, value_embedding(v)), v) for v in values), reverse=True)
            best, second = scored[0], scored[1]
            margin = max(0.0, best[0] - second[0])
            vals.append(best[1])
            conf *= min(1.0, 0.5 + margin)
        return Meaning(vals[0], vals[1]), conf

    def fit_temperature(self, pairs: list[tuple[str, Meaning]]):
        """Temperature scaling: choose T minimising NLL on held-out pairs."""
        best_t, best_nll = 1.0, float("inf")
        for t in [0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0]:
            nll = 0.0
            for msg, m in pairs:
                syms = msg.split()
                for p, val in enumerate((m.action, m.target)):
                    nll -= math.log(max(1e-9, self.posterior(p, syms[p], t)[val]))
            if nll < best_nll:
                best_t, best_nll = t, nll
        self.temperature = best_t
        return best_t
