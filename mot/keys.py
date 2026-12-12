"""One-time-key escalation (Figure 3).

The auditor pre-generates a batch of X25519 key pairs and hands the mediator
only the public halves. Each escalated span is sealed to the next unused
public key (ephemeral ECDH + HKDF + AES-GCM, the same shape as HPKE). The
mediator can lock but never unlock. Each private key decrypts exactly once
and is then destroyed (forward secrecy per escalation, in the spirit of
Signal's pre-published one-time prekeys / X3DH).
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"meaning-on-trial/escalation/v1"


def _raw_pub(pk: X25519PublicKey) -> bytes:
    return pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive(shared: bytes, key_id: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=INFO + key_id.encode()).derive(shared)


@dataclass
class Sealed:
    key_id: str
    batch_id: str
    eph_pub: bytes
    nonce: bytes
    ciphertext: bytes
    aad: bytes


class KeysExhausted(RuntimeError):
    pass


class AuditorKeyring:
    """Lives only on the auditor's device. Holds the private halves."""

    def __init__(self, name: str = "auditor"):
        self.name = name
        self._private: dict[str, X25519PrivateKey] = {}
        self._batch_of: dict[str, str] = {}
        self._revoked: set[str] = set()
        self._batches = 0

    def generate_batch(self, n: int) -> list[tuple[str, str, bytes]]:
        self._batches += 1
        batch_id = f"{self.name}-b{self._batches:03d}"
        out = []
        for i in range(n):
            kid = f"{batch_id}-k{i:04d}"
            sk = X25519PrivateKey.generate()
            self._private[kid] = sk
            self._batch_of[kid] = batch_id
            out.append((kid, batch_id, _raw_pub(sk.public_key())))
        return out

    def revoke_batch(self, batch_id: str):
        """E.g. the auditor's device was lost: drop every unused key in it."""
        self._revoked.add(batch_id)
        for kid in [k for k, b in self._batch_of.items() if b == batch_id]:
            self._private.pop(kid, None)

    def unseal(self, s: Sealed) -> bytes:
        if s.batch_id in self._revoked:
            raise PermissionError("batch revoked")
        sk = self._private.pop(s.key_id, None)     # single use: destroyed on use
        if sk is None:
            raise PermissionError("key already used or unknown")
        key = _derive(sk.exchange(X25519PublicKey.from_public_bytes(s.eph_pub)), s.key_id)
        return AESGCM(key).decrypt(s.nonce, s.ciphertext, s.aad)

    def unused(self) -> int:
        return len(self._private)


class MediatorKeyQueue:
    """Lives on the mediator. Holds public keys only."""

    def __init__(self):
        self._queue: list[tuple[str, str, bytes]] = []
        self._revoked: set[str] = set()

    def load(self, pubs):
        self._queue.extend(pubs)

    def revoke_batch(self, batch_id: str):
        self._revoked.add(batch_id)
        self._queue = [q for q in self._queue if q[1] != batch_id]

    def remaining(self) -> int:
        return len(self._queue)

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Sealed:
        if not self._queue:
            raise KeysExhausted("no one-time keys left: fail closed")
        kid, batch, pub = self._queue.pop(0)
        eph = X25519PrivateKey.generate()          # discarded after this call
        key = _derive(eph.exchange(X25519PublicKey.from_public_bytes(pub)), kid)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, plaintext, aad)
        return Sealed(kid, batch, _raw_pub(eph.public_key()), nonce, ct, aad)

    # The mediator has no unseal method by construction.
    holds_private_keys = False
