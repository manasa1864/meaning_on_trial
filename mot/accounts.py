"""Who is this person? Passphrase (something they know) plus an authenticator-app
code (something they have). Standard TOTP (RFC 6238: SHA-1, 6 digits, 30 s), so
Google Authenticator, Microsoft Authenticator and similar apps work.

Two files, each with one writer, so neither can overwrite the other's news:
  accounts.json        written by enroll.py. Per person: a salt, a scrypt verifier
                       for the passphrase, and the authenticator secret encrypted
                       with a second key derived from the passphrase. Reading the
                       file alone gives neither.
  accounts_state.json  written by the server: wrong tries, locks and the last used
                       code, so restarting the server resets none of them.

Every code works once. Three wrong attempts lock the account for five minutes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import threading
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STEP = 30
MAX_TRIES = 3
LOCK_SECONDS = 300
MIN_PASSPHRASE = 10
FAILED = "Sign-in failed. Check your ID, passphrase and current code."


class AuthError(Exception):
    pass


def new_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode()


def totp(secret: str, step: int, digits: int = 6) -> str:
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** digits).zfill(digits)


def matching_step(secret: str, code: str, now: float) -> int | None:
    """The time step this code belongs to: the current one or a neighbour (clock drift)."""
    given = code.strip().replace(" ", "").encode("utf-8", "replace")
    current = int(now // STEP)
    return next((s for s in (current - 1, current, current + 1)
                 if hmac.compare_digest(totp(secret, s).encode(), given)), None)


def _derive(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    out = hashlib.scrypt(passphrase.encode("utf-8", "replace"), salt=salt, n=2 ** 14, r=8, p=1, dklen=64)
    return out[:32], out[32:]                        # (verifier, encryption key)


def _retry(fn):
    """Windows refuses a file for a moment while another program has it open."""
    for wait in (0.05, 0.1, 0.2, 0.4):
        try:
            return fn()
        except PermissionError:
            time.sleep(wait)
    return fn()


def _load(path: str) -> dict:
    def read():
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    try:
        data = _retry(read)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        data = None
    if not isinstance(data, dict):                   # never treat a damaged file as "no accounts, no locks"
        raise AuthError(f"Sign-in is unavailable: {os.path.basename(path)} is damaged or cannot be read.")
    return data


def _save(path: str, data: dict):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    _retry(lambda: os.replace(tmp, path))


class AccountStore:
    def __init__(self, path: str, clock=time.time):
        self.path, self.clock = path, clock
        self.state_path = os.path.splitext(path)[0] + "_state.json"
        self.lock = threading.Lock()

    def people(self) -> list[str]:
        return sorted(_load(self.path))

    def version(self, person: str) -> str | None:
        """Changes when the account is reset, None when it is gone. Ends old sessions."""
        rec = _load(self.path).get(person)
        return rec["salt"] if rec else None

    def enroll(self, person: str, passphrase: str, secret: str, used_step: int = 0):
        if len(passphrase) < MIN_PASSPHRASE:
            raise AuthError(f"Use a passphrase of at least {MIN_PASSPHRASE} characters.")
        salt, nonce = os.urandom(16), os.urandom(12)
        verifier, key = _derive(passphrase, salt)
        with self.lock:
            data = _load(self.path)
            data[person] = {"salt": salt.hex(), "verifier": verifier.hex(), "nonce": nonce.hex(),
                            "secret": AESGCM(key).encrypt(nonce, secret.encode(), person.encode()).hex(),
                            "last_step": used_step}
            _save(self.path, data)

    def verify(self, person: str, passphrase: str, code: str):
        """Returns None when both factors are right; raises AuthError otherwise."""
        with self.lock:
            now = self.clock()
            rec = _load(self.path).get(person)
            if rec is None:
                _derive(passphrase, b"\0" * 16)                  # same work, same answer as for a real account
                raise AuthError(FAILED)
            state = _load(self.state_path)
            st = state.get(person)
            if not st or st["salt"] != rec["salt"]:              # new or reset account
                st = state[person] = {"salt": rec["salt"], "last_step": rec["last_step"], "fails": 0, "locked_until": 0}
            if now < st["locked_until"] <= now + LOCK_SECONDS:   # a clock set back cannot lock for longer
                raise AuthError("Too many wrong attempts. Wait five minutes.")
            # Counted before checking and saved first: a crash cannot hand out a free try.
            before = dict(st)
            st["fails"] += 1
            if st["fails"] >= MAX_TRIES:
                st["fails"], st["locked_until"] = 0, now + LOCK_SECONDS
            _save(self.state_path, state)
            verifier, key = _derive(passphrase, bytes.fromhex(rec["salt"]))
            step = None
            if hmac.compare_digest(verifier.hex(), rec["verifier"]):
                secret = AESGCM(key).decrypt(bytes.fromhex(rec["nonce"]), bytes.fromhex(rec["secret"]),
                                             person.encode()).decode()
                step = matching_step(secret, code, now)
            if step is None:
                raise AuthError(FAILED)
            if step <= st["last_step"]:                          # neither a wrong try nor a success
                state[person] = before
                _save(self.state_path, state)
                raise AuthError("That code was already used. Wait for the next one in your app.")
            st["fails"], st["locked_until"], st["last_step"] = 0, 0, step
            _save(self.state_path, state)
