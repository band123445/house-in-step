"""Local Ed25519 identity for one paired installation.

The private key is generated inside Home Assistant and stored only in the
integration's private ``.storage`` file. It never leaves the host and is never
logged; the server only learns the public key at claim time.
"""
from __future__ import annotations

import hashlib
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .protocol import Fault, b64, canonical, unb64


class Signer:
    def __init__(self, private_bytes: bytes) -> None:
        try:
            self._key = Ed25519PrivateKey.from_private_bytes(private_bytes)
        except (ValueError, TypeError):
            raise Fault("setup_unavailable") from None
        public = self._key.public_key().public_bytes(serialization.Encoding.Raw,
                                                     serialization.PublicFormat.Raw)
        self.public_key = b64(public)
        # ConnectorRequestVerifier: hash('sha256', $public) === X-HA-Key-Id.
        self.key_id = hashlib.sha256(public).hexdigest()

    def __repr__(self) -> str:  # Never expose key material in logs or diagnostics.
        return f"Signer(key_id={self.key_id[:12]}…)"

    @classmethod
    def generate(cls) -> "Signer":
        return cls(cls.generate_bytes())

    @staticmethod
    def generate_bytes() -> bytes:
        return Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption())

    @classmethod
    def from_stored(cls, value: str) -> "Signer":
        return cls(unb64(value, 32))

    def private_for_storage(self) -> str:
        return b64(self._key.private_bytes(serialization.Encoding.Raw,
                                           serialization.PrivateFormat.Raw,
                                           serialization.NoEncryption()))

    def headers(self, path: str, timestamp: int, nonce: str, raw: bytes) -> dict[str, str]:
        unb64(nonce, 16)
        signature = self._key.sign(canonical(path, timestamp, nonce, raw))
        return {"X-HA-Key-Id": self.key_id, "X-HA-Timestamp": str(timestamp),
                "X-HA-Nonce": nonce, "X-HA-Signature": b64(signature),
                "Content-Type": "application/json", "Accept": "application/json"}

    def realtime_proof(self, challenge: str, state: dict) -> str:
        """Proof of possession for the separate Iconic Home stream protocol."""
        payload = "\n".join(("helpdraft.iconic-home.stream/1", challenge,
                             state["installation_id"], str(state["generation"]),
                             str(state["selection_revision"]), state["selection_hash"]))
        return b64(self._key.sign(payload.encode("ascii")))

    @staticmethod
    def nonce() -> str:
        return b64(secrets.token_bytes(16))
