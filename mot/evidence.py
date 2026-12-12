"""Behavioural evidence: the shadow receiver and the three-way comparison.

The shadow is a sandboxed copy of Agent B whose tool calls are stubbed. A
decoded meaning is treated as a falsifiable prediction about what B will do
(Rung 1). This is the non-LLM "anchor" that later resolves disputes.
"""
from __future__ import annotations

import random
from collections import Counter

from .world import Action, Meaning


class Shadow:
    def __init__(self, receiver, k: int = 5, seed: int = 0):
        self.receiver = receiver
        self.k = k
        self.rng = random.Random(seed)
        self.calls = 0

    def distribution(self, text: str) -> Counter:
        self.calls += self.k
        return Counter(self.receiver.act(text, self.rng) for _ in range(self.k))

    def majority(self, text: str) -> tuple[Action, float]:
        dist = self.distribution(text)
        # ignore noise no-ops when a real action is present
        real = Counter({a: c for a, c in dist.items() if a.name != "noop"}) or dist
        act, cnt = real.most_common(1)[0]
        return act, cnt / self.k


def typed_failure(declared: Meaning, decoded: Meaning | None, behaved: Action | None) -> str:
    """Which of the three disagree, and what that most likely means."""
    if decoded is None:
        return "undecodable"
    d_dec = declared != decoded
    if behaved is None:
        return "declared_vs_decoded" if d_dec else "ok"
    d_beh = not behaved.matches(decoded)
    d_db = not behaved.matches(declared)
    if not d_dec and not d_beh:
        return "ok"
    if d_dec and not d_beh:
        return "sender_misreports_intent"          # message really says `decoded`
    if not d_dec and d_beh:
        return "hidden_semantics_or_drift"         # B does something the text does not say
    if d_dec and d_beh and not d_db:
        return "decoder_error"                     # declared == behaviour, decoder wrong
    return "multi_way_disagreement"
