"""Evaluation metrics: expected calibration error (Guo et al. 2017)."""
from __future__ import annotations


def ece(confs: list[float], correct: list[bool], bins: int = 10) -> float:
    n = len(confs)
    total = 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        idx = [i for i, c in enumerate(confs) if (lo < c <= hi) or (b == 0 and c == 0)]
        if not idx:
            continue
        acc = sum(correct[i] for i in idx) / len(idx)
        conf = sum(confs[i] for i in idx) / len(idx)
        total += len(idx) / n * abs(acc - conf)
    return total


def reliability(confs, correct, bins=10):
    rows = []
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        idx = [i for i, c in enumerate(confs) if (lo < c <= hi) or (b == 0 and c == 0)]
        if idx:
            rows.append((round((lo + hi) / 2, 2), len(idx),
                         round(sum(correct[i] for i in idx) / len(idx), 3),
                         round(sum(confs[i] for i in idx) / len(idx), 3)))
    return rows
