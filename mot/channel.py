"""Authenticated, encrypted agent <-> mediator channel (Figure 1, outer shell).

Agents sign with Ed25519 and encrypt with a per-session AES-GCM key shared
with the mediator. The mediator verifies signature, nonce freshness and
integrity, then re-encrypts and re-signs for the receiver. Agents never hold
a key for each other, so the mediator is the only path between them.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass
class Envelope:
    msg_id: str
    sender: str
    receiver: str
    nonce: bytes
    ciphertext: bytes
    signature: bytes
    declared_commitment: str   # hash of the sender's declared intent


class Identity:
    def __init__(self, name: str):
        self.name = name
        self._sk = Ed25519PrivateKey.generate()
        self.pk = self._sk.public_key()
        self.session_key = AESGCM.generate_key(bit_length=256)

    def seal(self, msg_id: str, receiver: str, payload: dict, commitment: str) -> Envelope:
        nonce = os.urandom(12)
        ct = AESGCM(self.session_key).encrypt(nonce, json.dumps(payload).encode(), msg_id.encode())
        sig = self._sk.sign(msg_id.encode() + nonce + ct)
        return Envelope(msg_id, self.name, receiver, nonce, ct, sig, commitment)

    def sign(self, data: bytes) -> bytes:
        return self._sk.sign(data)


class ChannelError(Exception):
    pass


class MediatorChannel:
    def __init__(self):
        self.ident = Identity("mediator")
        self.directory: dict[str, Identity] = {}
        self._seen_nonces: set[bytes] = set()

    def register(self, ident: Identity):
        self.directory[ident.name] = ident

    def open(self, env: Envelope) -> tuple[dict, dict]:
        """Returns (payload, crypto_report). Raises ChannelError on failure."""
        report = {"decryption": "fail", "signature": "fail", "integrity": "fail", "replay": "fail"}
        ident = self.directory.get(env.sender)
        if ident is None:
            raise ChannelError("unknown sender")
        try:
            ident.pk.verify(env.signature, env.msg_id.encode() + env.nonce + env.ciphertext)
            report["signature"] = "ok"
        except InvalidSignature as e:
            raise ChannelError("bad signature") from e
        if env.nonce in self._seen_nonces:
            raise ChannelError("replayed nonce")
        self._seen_nonces.add(env.nonce)
        report["replay"] = "ok"
        try:
            pt = AESGCM(ident.session_key).decrypt(env.nonce, env.ciphertext, env.msg_id.encode())
            report["decryption"] = report["integrity"] = "ok"
        except InvalidTag as e:
            raise ChannelError("integrity failure") from e
        return json.loads(pt), report

    def forward(self, msg_id: str, receiver: str, text: str) -> Envelope:
        """Re-encrypt and re-sign with a fresh id for the receiver."""
        rid = self.directory[receiver]
        new_id = msg_id + "/fwd"
        nonce = os.urandom(12)
        ct = AESGCM(rid.session_key).encrypt(nonce, json.dumps({"text": text}).encode(), new_id.encode())
        sig = self.ident.sign(new_id.encode() + nonce + ct)
        return Envelope(new_id, "mediator", receiver, nonce, ct, sig, "")

    @staticmethod
    def receive(ident: Identity, env: Envelope, mediator_pk) -> str:
        mediator_pk.verify(env.signature, env.msg_id.encode() + env.nonce + env.ciphertext)
        pt = AESGCM(ident.session_key).decrypt(env.nonce, env.ciphertext, env.msg_id.encode())
        return json.loads(pt)["text"]
