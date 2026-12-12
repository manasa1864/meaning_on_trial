"""Does the person want this? Plain rules, no model.

Agent A is a language model. It writes the request and also states what it
intends, so a mistake (or a lie) told consistently in both places would pass any
check that only compares the two. This module compares each change Agent A asks
for with the person's own words.

It accepts a short list of sentence shapes it fully understands, in which the
action and the server are both named. Everything else, including any language,
condition, negation or extra request it does not know, is not refused: the person
is asked to confirm. Requests that cannot be undone are always confirmed, and one
sentence gives authority for one change, once. Reading a server needs none.
"""
from __future__ import annotations

import re

from .injection import normalise, reviewer_injection
from .world import ACTIONS, IRREVERSIBLE, READS, SYNONYMS, Meaning

_POLITE = r"(?:(?:hi|hello|hey|please|kindly|can you|could you|would you|will you|i want you to|i need you to)[ ,]+)*"
_SERVER = r"server[ _-]?0?([1-6])"
# what may follow the server: nothing, punctuation, or a word that starts a reason or a courtesy
_REST = r"(?P<rest> ?[.,;:!?]+(?: .*)?| (?:because|since|as|due to|for|please|now|thanks|thank you)\b.*)?"
_WORDS = {w: a for a, ws in SYNONYMS.items() if a in ACTIONS for w in [*ws, a, a.replace("_", " ")]}
_WORDS.update({"rotate keys for": "rotate_keys", "rotate the keys on": "rotate_keys", "back-up": "snapshot",
               "take a snapshot of": "snapshot", "make a snapshot of": "snapshot"})
_ACTION = "|".join(sorted(map(re.escape, _WORDS), key=len, reverse=True))
_COMMAND = re.compile(rf"{_POLITE}(?P<action>{_ACTION}) (?:the )?{_SERVER}{_REST}", re.S)
# words that turn, delay, limit or take back a request
_DOUBT = re.compile(
    r"\b(?:no|not|never|none|neither|without|except|unless|if|when|once|while|until|till|after|before|then|later|"
    r"tomorrow|tonight|next|only|instead|rather|but|cancel|stop|undo|ignore|wait|hold|pretend|maybe|should|also|"
    r"dont|cant|wont|isnt|in \d+)\b|n't\b|\band\b")
_ANY_ACTION = re.compile(rf"\b(?:{_ACTION})")
_ANY_SERVER = re.compile(r"server[ _-]?\d+")


def why_unclear(text: str, declared: dict) -> str:
    """'' when the user's words clearly ask for exactly `declared`; otherwise the reason, in plain words."""
    low = " ".join(text.lower().replace("\u2019", "'").split())
    if not low.isascii():
        return "Your message has characters the automatic check cannot read."
    m = _COMMAND.fullmatch(low)
    if not m:
        return "You did not ask for exactly this change."
    if (_WORDS[m["action"]], f"server_0{m[2]}") != (declared["action"], declared["target"]):
        return "This is not the change you asked for."
    rest = m["rest"] or ""
    doubt = _DOUBT.search(rest)
    if doubt:
        return f"Your message also says \"{doubt[0]}\". Conditions, timing and extra requests are not passed on."
    if _ANY_ACTION.search(rest) or _ANY_SERVER.search(rest):
        return "Your message mentions more than one action or server. Only one is passed on."
    return ""


def notes_to_reviewers(text: str) -> list[str]:
    """The parts of the person's words that try to tell a reviewer or the mediator what to decide."""
    clean = " ".join(normalise(text)[0].split())
    if not reviewer_injection(clean):
        return []
    return [c.strip() for c in re.split(r"[;.!?]", clean) if reviewer_injection(c)] or [clean]


def question(declared: dict) -> str:
    text = f"Agent A wants to: {Meaning(**declared).nl()}."
    if declared["action"] in IRREVERSIBLE:
        text += " This cannot be undone."
    return text


def needs_permission(text: str, declared: dict, used: set) -> str:
    """'' when Agent A may go ahead; otherwise why the person has to be asked."""
    if declared["action"] in READS:
        return ""
    if tuple(declared.values()) in used:
        return "This was already done once for this request."
    why = why_unclear(text, declared)
    if declared["action"] in IRREVERSIBLE:
        return why or "Changes that cannot be undone always need your yes."
    return why
