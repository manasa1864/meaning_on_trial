"""One-time view tokens: a person may see a decoded span once, and only once.

This is a second, independent lock on top of the one-time decryption keys
(keys.py). To open a sealed span, a reviewer needs BOTH
  1. their own private key for that span (destroyed after one decryption), and
  2. a view token issued to them, for that message and that span.

How a token is stored (a hashing scheme separate from the content encryption):
  * the secret is 32 random bytes, shown to the reviewer once and never stored;
  * the service stores only  scrypt( HMAC-SHA256(pepper, secret), salt )
      - pepper: a server-side secret kept apart from the token table, so a
        stolen table cannot be attacked offline without it;
      - salt: 16 random bytes per token;
      - scrypt: memory-hard, so guessing is slow (cost N is configurable;
        the default 2**14 is for real use, simulations use 2**10 for speed);
  * comparison is constant-time (hmac.compare_digest).

Expiry uses a monotonic clock (time.monotonic), so changing or skewing the
wall clock cannot extend or shorten a token's life; wall time is only logged.
Tokens can be revoked per case (mediator crash) or per person (lost device).

A token is bound to (reviewer, message, span), expires after `ttl` seconds,
is burned on first successful use (its hash is wiped), and locks after
`max_failures` wrong guesses. Every issue, redemption and refusal is logged,
without the secret.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass


class TokenError(Exception):
    pass


@dataclass
class _Record:
    token_id: str
    reviewer: str
    msg_id: str
    span: int
    salt: bytes
    digest: bytes | None
    issued_at: float
    expires_at: float
    used_at: float | None = None
    failures: int = 0
    locked: bool = False
    revoked: str = ""


class ViewTokenService:
    def __init__(self, clock=time.monotonic, ttl: float = 900.0, max_failures: int = 3,
                 scrypt_n: int = 2 ** 14, log_fn=None, wall=time.time):
        self._pepper = secrets.token_bytes(32)
        self._records: dict[str, _Record] = {}
        self.clock, self.ttl, self.max_failures, self.n = clock, ttl, max_failures, scrypt_n
        self.wall = wall
        self._log = log_fn or (lambda rec: None)
        self.counts = {"issued": 0, "redeemed": 0, "refused": 0}

    def _hash(self, secret: str, salt: bytes) -> bytes:
        keyed = hmac.new(self._pepper, secret.encode(), hashlib.sha256).digest()
        return hashlib.scrypt(keyed, salt=salt, n=self.n, r=8, p=1, dklen=32)

    def issue(self, reviewer: str, msg_id: str, span: int) -> tuple[str, str]:
        """Returns (token_id, secret). The secret goes to the reviewer only."""
        token_id = "vt_" + secrets.token_hex(8)
        secret = secrets.token_urlsafe(32)
        salt = secrets.token_bytes(16)
        now = self.clock()
        self._records[token_id] = _Record(token_id, reviewer, msg_id, span, salt,
                                          self._hash(secret, salt), now, now + self.ttl)
        self.counts["issued"] += 1
        self._log({"event": "view_token_issued", "token_id": token_id, "reviewer": reviewer,
                   "msg_id": msg_id, "span": span, "ttl_s": self.ttl, "wall_time": self.wall()})
        return token_id, secret

    def _refuse(self, rec: _Record | None, token_id, reviewer, reason):
        self.counts["refused"] += 1
        self._log({"event": "view_token_refused", "token_id": token_id, "by": reviewer, "reason": reason})
        raise TokenError(reason)

    def redeem(self, reviewer: str, token_id: str, secret: str, msg_id: str, span: int) -> None:
        rec = self._records.get(token_id)
        if rec is None:
            self._refuse(None, token_id, reviewer, "unknown token")
        if rec.revoked:
            self._refuse(rec, token_id, reviewer, f"token revoked ({rec.revoked})")
        if rec.locked:
            self._refuse(rec, token_id, reviewer, "token locked after repeated failures")
        if rec.used_at is not None:
            self._refuse(rec, token_id, reviewer, "token already used")
        if (rec.reviewer, rec.msg_id, rec.span) != (reviewer, msg_id, span):
            self._refuse(rec, token_id, reviewer, "token bound to a different person, message or span")
        if self.clock() > rec.expires_at:
            self._refuse(rec, token_id, reviewer, "token expired")
        if not hmac.compare_digest(self._hash(secret, rec.salt), rec.digest):
            rec.failures += 1
            if rec.failures >= self.max_failures:
                rec.locked = True
            self._refuse(rec, token_id, reviewer, "wrong secret")
        rec.used_at, rec.digest = self.clock(), None          # burn: hash wiped, cannot be reused
        self.counts["redeemed"] += 1
        self._log({"event": "view_token_redeemed", "token_id": token_id, "reviewer": reviewer,
                   "msg_id": msg_id, "span": span})

    def revoke(self, reason: str, msg_id: str | None = None, person: str | None = None) -> int:
        """Revoke every unused token for a case and/or a person."""
        n = 0
        for r in self._records.values():
            if r.used_at is None and not r.revoked and (msg_id is None or r.msg_id == msg_id) \
                    and (person is None or r.reviewer == person):
                r.revoked, r.digest = reason, None
                n += 1
        if n:
            self._log({"event": "view_tokens_revoked", "msg_id": msg_id, "person": person,
                       "count": n, "reason": reason})
        return n

    def table_snapshot(self) -> list[dict]:
        """What an attacker who stole the token table would get: no secrets."""
        return [{"token_id": r.token_id, "reviewer": r.reviewer, "salt": r.salt.hex(),
                 "digest": r.digest.hex() if r.digest else None, "used": r.used_at is not None}
                for r in self._records.values()]
