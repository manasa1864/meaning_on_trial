"""The dispute game (Rung 2).

The clerk (mediator) commits its per-span reading in a Merkle tree. A watcher
that reads any span differently has a different root; bisection over the two
trees finds the disputed leaves using only hashes, in O(log n) comparisons per
leaf (the interactive bisection of optimistic-rollup fraud proofs, and the
"zoom in to one step" idea of doubly-efficient debate). The leaf is settled by
a behavioural oracle; only if that is inconclusive does a human open the one
disputed span.
"""
from __future__ import annotations

from dataclasses import dataclass

from .util import sha256


def leaf_hash(i: int, label: str) -> str:
    return sha256(f"leaf|{i}|{label}")


class MerkleTree:
    def __init__(self, labels: list[str]):
        self.labels = labels
        level = [leaf_hash(i, l) for i, l in enumerate(labels)] or [sha256("empty")]
        self.levels = [level]
        while len(level) > 1:
            if len(level) % 2:
                level = level + [level[-1]]
            level = [sha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
            self.levels.append(level)

    @property
    def root(self) -> str:
        return self.levels[-1][0]

    def node(self, depth_from_top: int, index: int) -> str | None:
        lvl = self.levels[len(self.levels) - 1 - depth_from_top]
        return lvl[index] if index < len(lvl) else None


def bisect(a: MerkleTree, b: MerkleTree) -> tuple[list[int], int]:
    """Return (differing leaf indices, number of hash comparisons)."""
    comparisons = 1
    if a.root == b.root:
        return [], comparisons
    assert len(a.levels) == len(b.levels), "trees must commit the same segmentation"
    frontier = [0]
    depth = 0
    while depth < len(a.levels) - 1:
        depth += 1
        nxt = []
        for idx in frontier:
            for child in (2 * idx, 2 * idx + 1):
                na, nb = a.node(depth, child), b.node(depth, child)
                if na is None:
                    continue
                comparisons += 1
                if na != nb:
                    nxt.append(child)
        frontier = nxt
    leaves = sorted({i for i in frontier if i < len(a.labels)})
    return leaves, comparisons


@dataclass
class Challenge:
    watcher: str
    span: int
    clerk_label: str
    watcher_label: str
    resolved_by: str = ""       # "behaviour" | "human" | "unresolved"
    winner: str = ""            # "clerk" | "watcher"


class Bonds:
    def __init__(self, names, start=100.0):
        self.balance = {n: start for n in names}

    def settle(self, ch: Challenge, reward=5.0, slash=10.0):
        if ch.winner == "watcher":
            self.balance[ch.watcher] += reward
        elif ch.winner == "clerk":
            self.balance[ch.watcher] -= slash

    def solvent(self, name) -> bool:
        return self.balance.get(name, 0) > 0
