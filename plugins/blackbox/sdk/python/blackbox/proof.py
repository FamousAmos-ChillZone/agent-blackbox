"""The engine's proof that it is the engine the record names, before the client sends the owner key.

Usage::

    nonce = new_nonce()
    # GET /api/v1/health?nonce=<nonce>  ->  {"proof": ...}
    if not verify(key, nonce, record.port, record.instance_id, answer["proof"]): refuse

The engine signs ``blackbox-engine-proof/v1 \\n nonce \\n port \\n instance_id`` with HMAC-SHA256 under the
owner key. Only a holder of the key can sign a fresh nonce, so a program that took the port first can
not; and the port it signs is the one it serves on, so a program relaying the challenge to the real
engine on another port gets a proof for the wrong port (design §3.3). The client sends nothing secret
until the proof checks out.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

CONTEXT = "blackbox-engine-proof/v1"


def new_nonce() -> str:
    """A fresh challenge (never reused)."""
    return secrets.token_urlsafe(24)


def sign(key: str, nonce: str, port: int, instance_id: str) -> str:
    """The proof for *nonce* — the engine's side; the client only checks it."""
    text = "\n".join((CONTEXT, nonce, str(int(port)), instance_id))
    return hmac.new(key.encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()


def verify(key: str, nonce: str, port: int, instance_id: str, proof: object) -> bool:
    """True when *proof* is the engine's signature of *nonce* for *port* and *instance_id*."""
    return isinstance(proof, str) and hmac.compare_digest(sign(key, nonce, port, instance_id), proof)


__all__ = ["CONTEXT", "new_nonce", "sign", "verify"]
