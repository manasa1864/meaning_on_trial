"""The last gate: what Agent B decides to do is compared with what was approved.

Agent B (a language model) cannot act on a server itself. It can only name one
action, and that action is carried out only if it is exactly the approved one.
Servers are simulated: carrying out an action means recording it.
"""
from __future__ import annotations

DONE, NOTHING, DEVIATED = "done", "nothing", "deviated"


def requested(reply: dict) -> tuple[str, str] | None:
    """The (action, target) Agent B asks for. None: it asks for nothing."""
    action = str(reply.get("action") or "none").strip().lower().replace(" ", "_").replace("-", "_")
    target = str(reply.get("target") or "").strip().lower()
    return None if action in ("none", "null", "noop") else (action, target)


def check(approved, reply: dict) -> str:
    """`approved` is the Meaning that was delivered."""
    want = requested(reply)
    if want is None:
        return NOTHING
    return DONE if want == (approved.action, approved.target) else DEVIATED
