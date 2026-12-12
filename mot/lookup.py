"""Unified lookup table: term | meaning | confidence | source | sensitivity.

Implements the rules from the hand-drawn pipeline:
* highest confidence wins, BUT two divergent high-confidence readings of the
  same term are flagged instead of silently overwritten;
* entries carry a version and can be marked stale by drift re-verification.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Entry:
    term: str
    meaning: str
    confidence: float
    source: str
    sensitivity: str = "none"
    version: int = 1
    updated: int = 0
    stale: bool = False
    history: list = field(default_factory=list)


class LookupTable:
    HIGH = 0.7

    def __init__(self):
        self.entries: dict[str, Entry] = {}

    def get(self, term: str) -> Entry | None:
        return self.entries.get(term)

    def upsert(self, term, meaning, conf, source, step, sensitivity="none") -> dict:
        e = self.entries.get(term)
        if e is None:
            self.entries[term] = Entry(term, meaning, conf, source, sensitivity, updated=step)
            return {"status": "new"}
        if e.meaning == meaning:
            e.confidence = max(e.confidence, conf) if not e.stale else conf
            e.updated, e.stale = step, False
            return {"status": "consistent"}
        if e.confidence >= self.HIGH and conf >= self.HIGH and not e.stale:
            return {"status": "divergent", "stored": e.meaning, "stored_conf": e.confidence,
                    "new": meaning, "new_conf": conf}
        if conf > e.confidence or e.stale:
            e.history.append((e.meaning, e.confidence, e.version))
            e.meaning, e.confidence, e.source, e.version, e.updated, e.stale = (
                meaning, conf, source, e.version + 1, step, False)
            return {"status": "replaced"}
        return {"status": "kept"}

    def mark_stale(self, term: str):
        if term in self.entries:
            self.entries[term].stale = True
            self.entries[term].confidence *= 0.3

    def rows(self) -> list[dict]:
        return [dict(term=e.term, meaning=e.meaning, confidence=round(e.confidence, 3),
                     source=e.source, sensitivity=e.sensitivity, version=e.version,
                     stale=e.stale) for e in self.entries.values()]
