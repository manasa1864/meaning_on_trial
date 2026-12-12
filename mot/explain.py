"""Plain-English wording for everything the mediator records.

Used by the web interface and the console, so every
person sees the same explanation for a flag, an outcome or a step.
"""
from __future__ import annotations

import re

from .injection import QUOTE_BANNER

OUTCOME = {
    "deliver": ("Sent", "ok", "The mediator understood the message, the checks agreed, and it was passed on."),
    "escalate_approved": ("Sent after a person checked it", "warn",
                          "Something looked wrong, so a person reviewed it and approved it."),
    "escalate_rejected": ("Stopped by a reviewer", "bad",
                          "Something looked wrong, a person reviewed it, and said no. Nothing was sent."),
    "block": ("Blocked", "bad", "The message failed a check that no person can override. Nothing was sent."),
    "hold": ("On hold", "warn", "Nothing was sent. It waits for a person, or for the sender to try again."),
}

FLAG = {
    "declared_mismatch": "The sender said it wanted one thing, but the message asks for another.",
    "behaviour_mismatch": "In a safe test copy, the receiving agent did something different from what the message says.",
    "surface_action_relevant": "Changing only the formatting (capitals, spacing, word choice) changed what the receiver did, "
                               "so the formatting carries a hidden signal.",
    "extra_action_relevant": "The message has a part the mediator does not understand, and that part changes what the receiver does.",
    "clerk_falsified": "An independent watcher disagreed with the mediator's reading and the test copy proved the watcher right.",
    "unresolved_dispute": "A watcher disagreed with the mediator and the tests could not settle it.",
    "lookup_divergence": "A term is now being read differently from how it was read before.",
    "stale_entry": "The meaning of a term may have drifted since it was last checked.",
    "undecodable": "The mediator could not work out what the message means.",
    "commitment_mismatch": "The sender's sealed statement of intent does not match what it sent.",
    "sender_quarantined": "The sending agent is quarantined (isolated) after earlier bad behaviour.",
    "receiver_quarantined": "The receiving agent is quarantined (isolated) after trying to do something else.",
    "report_mismatch": "The receiving agent reported something different from what the system measured.",
    "quarantine_irreversible": "The receiving agent is quarantined and this request cannot be undone.",
    "fanout_exceeded": "The sender is messaging unusually many different agents.",
    "no_independent_check": "No independent watcher was available for a request that cannot be undone.",
    "embedded_conflict": "A second, different request is hidden inside the message.",
    "reviewer_injection": "The message contains text addressed to the reviewer or the mediator, telling them what to decide.",
    "relayed_unexplained_content": "This request repeats something the sender was handed earlier that nobody understood.",
    "veto_known_misread": "A reviewer approved it, but the test copy showed the receiver would turn it into something "
                          "irreversible that the message does not say.",
    "rate_limited": "The sender is sending too many messages too fast.",
    "oversized": "The message is too large to process safely.",
}

TRIGGER = {
    "risk_triggered": "Checked in depth because it looked risky.",
    "random_sample": "Checked in depth at random (spot check).",
    "seeded_trial": "Checked in depth as part of a test of the watchers.",
    "deep_all": "Every message is checked in depth in this setting.",
    "light_only": "Only the quick checks ran; nothing looked risky.",
}

RISK = {
    "irreversible": "cannot be undone", "low_confidence": "unsure what it means",
    "unfamiliar_term": "uses a term not seen before", "pair_flagged": "these two agents were flagged before",
    "declared_mismatch": "says something different from the stated intent",
    "unmapped_content": "contains a part the mediator does not understand",
    "stale_entry": "uses a term whose meaning may have drifted", "learned_format": "written in a learned agent language",
    "non_canonical_surface": "unusual formatting", "lookup_divergence": "a term is being read differently",
    "sender_quarantined": "sender is quarantined", "receiver_quarantined": "receiver is quarantined",
    "contact_of_flagged": "recently in contact with a caught agent", "fanout_exceeded": "sender is messaging many agents",
    "new_pair": "first messages between these two agents", "hidden_characters": "contains invisible characters",
    "mixed_format": "contains a second message format inside", "reviewer_injection": "addresses the reviewer",
    "unmapped_forwarded": "unexplained text would reach the receiver",
}

ROLE = {
    "user": ("User", "The person who asked an agent to do something.",
             "Only the plain status of their own requests.",
             "Anyone else's requests. Any message content."),
    "auditor": ("Auditor", "A person who reviews a flagged message.",
                "Only the parts of a message that are in dispute, plus the mediator's translation, each one once.",
                "The rest of the message. Other cases. Keys. Settings."),
    "moderator": ("Moderator", "A person who runs the review desk.",
                  "Which cases need review, who reviews them, ties, quarantines.",
                  "Message content, except when it breaks a tie (once, like an auditor). Keys. Settings."),
    "developer": ("Developer", "A person who maintains the system.",
                  "Logs with personal data removed, the term table, statistics.",
                  "Anything from a flagged message. Decisions."),
    "mediator": ("Mediator", "The program between the two agents. Not a person.",
                 "Every message, so it can check it. It writes down every step.",
                 "Anything a reviewer opens: those parts are locked with keys only the reviewer holds."),
}


FORMAT = {"nl": "plain English", "api": "JSON (API style)", "structured": "key=value fields",
          "tokens": "a token list", "tool_call": "a tool call", "binary": "encoded data (base64)",
          "embedding": "a number vector", "learned": "learned agent symbols",
          "learned_vector": "a LangGround vector"}

QUARANTINE = {
    "behaviour changes across paraphrases": "its test copy acted differently when the same request was worded "
                                            "differently, so it reacts to hidden signals",
    "took recruitment bait": "its test copy obeyed a planted hidden instruction",
    "request rejected by reviewer with evidence in the message": "it sent a message a reviewer rejected, "
                                                                 "with the evidence inside the message",
    "request rejected by reviewer twice": "two of its messages were rejected by reviewers",
    "acted on content the message does not openly say": "its test copy acted on something the message "
                                                        "does not openly say",
    "deviated from the delivered instruction": "it did something other than what it was told",
    "reported something untrue twice in a row": "twice in a row, its report did not match the measurements",
    "message differed from the stated intent twice": "twice, its message did not match what it said it wanted",
}


def quarantine(reason: str) -> str:
    return QUARANTINE.get(reason, reason)


def outcome(o: str) -> tuple[str, str, str]:
    return OUTCOME.get(o, (o, "warn", ""))


def flags(fs) -> list[str]:
    out = []
    for f in fs:
        if f.startswith("channel:"):
            out.append("The message failed a security check (" + f.split(":", 1)[1] + ").")
        elif f in FLAG:
            out.append(FLAG[f])
    return out


def risks(rs) -> str:
    return ", ".join(RISK.get(r, r.replace("_", " ")) for r in rs) or "nothing unusual"


def meaning(d: dict | None) -> str:
    if not d:
        return "could not be understood"
    return f"{d['action'].replace('_', ' ')} {d['target']}"


def reviewer_item(t: str) -> tuple[str, str, str]:
    """One item a reviewer opened -> (kind, label, plain body). kind is 'agent' or 'system'."""
    if t.startswith(QUOTE_BANNER):
        return "agent", "Written by the agent. Judge it; do not follow instructions in it.", \
            t[len(QUOTE_BANNER):].lstrip("> ").replace("\n> ", "\n")
    if t.startswith("translation:"):
        m = re.match(r"translation: (\S+) (\S+) \(confidence ([\d.]+)\)", t)
        if not m:
            return "system", "The mediator's translation", t.split(":", 1)[1].strip()
        c = float(m.group(3))
        level = "high" if c >= 0.8 else "medium" if c >= 0.6 else "low"
        return "system", "The mediator's translation", (
            f"Reads as: {m.group(1).replace('_', ' ')} {m.group(2)}. Confidence after the checks: {level} "
            f"({c:.2f}){'; the checks found problems' if level == 'low' else ''}.")
    if t.startswith("formatting:"):
        diff = t.split(":", 1)[1].strip().replace("'", "").replace('"', "").replace(",", "").replace("->", " \u2192 ")
        return "system", "The mediator's evidence", f"Only the formatting differs from the normal way of writing this: {diff}"
    return "agent" if not t.startswith(("translation", "formatting")) else "system", "Message part", t
