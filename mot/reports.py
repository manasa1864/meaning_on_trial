"""Agent B's answer to Agent A, treated as a claim that can be false.

Agent B reports numbers and states; the system measured the same server a moment
earlier. Only a report that matches the measurements is passed on, and it is
written again from the checked fields, so Agent B's free text never reaches
Agent A. Its suggestion for a next step can only be one of the known actions.
"""
from __future__ import annotations

from .world import ACTIONS, CANONICAL_WORD


def _same(claim, fact) -> bool:
    if isinstance(fact, int):
        try:
            return float(str(claim).strip().rstrip("%")) == fact
        except ValueError:
            return False
    return str(claim).strip().lower() == fact.lower()


def false_claims(claims, facts: dict) -> list[str]:
    """The fields that are wrong or missing. Empty: the report is true and complete."""
    if not isinstance(claims, dict):
        return list(facts)
    return [k for k, v in facts.items() if k not in claims or not _same(claims[k], v)]


def suggestion(value) -> str:
    a = str(value or "").strip().lower().replace(" ", "_")
    return a if a in ACTIONS else ""


def render(target: str, facts: dict, suggest: str = "") -> str:
    if facts["health"] == "deleted":
        return f"{target} no longer exists: it was deleted."
    text = (f"{target}: health {facts['health']}, cpu {facts['cpu']}%, disk {facts['disk']}% full, "
            f"latency {facts['latency_ms']} ms, traffic {facts['traffic']}, last snapshot {facts['snapshot']}, "
            f"keys {facts['keys_days']} days old.")
    return text + (f" I suggest: {CANONICAL_WORD[suggest]} {target}." if suggest else " I suggest no change.")
