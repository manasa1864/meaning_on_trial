"""Redact-by-default: typed placeholders replace sensitive values.

The lookup table, audit log and trace only ever see the redacted form.
Raw values exist only in the moment of escalation, and are then sealed to
the auditor's one-time key (keys.py).
"""
from __future__ import annotations

import re

PATTERNS = [
    ("email", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
    ("patient_id", re.compile(r"\bPT-\d{4,}\b")),
    ("account", re.compile(r"\bACCT-\d{4,}\b")),
    ("phone", re.compile(r"\+?\d[\d -]{8,}\d")),
]


def redact(text: str) -> tuple[str, list[str]]:
    found = []
    out = text
    for kind, pat in PATTERNS:
        if pat.search(out):
            found.append(kind)
            out = pat.sub(f"[PII:{kind}]", out)
    return out, found


def sensitivity(text: str) -> str:
    _, found = redact(text)
    return ",".join(found) if found else "none"
