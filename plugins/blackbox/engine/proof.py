"""The engine's side of the connection proof: sign a client's nonce for this port and instance.

Usage::

    sign_proof(key, nonce, port, instance_id)   # -> the hex HMAC the client's ``proof.verify`` checks

The client (``sdk/python/blackbox_sdk/proof.py``) can not import the plugin, so the four lines are
written twice; ``test_blackbox_engine`` proves the two sides agree (a drift fails it).
"""

from __future__ import annotations

import hashlib
import hmac

CONTEXT = "blackbox-engine-proof/v1"


def sign_proof(key: str, nonce: str, port: int, instance_id: str) -> str:
    """HMAC-SHA256 under the owner *key* of the context, *nonce*, *port* and *instance_id*."""
    text = "\n".join((CONTEXT, nonce, str(int(port)), instance_id))
    return hmac.new(key.encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()


__all__ = ["CONTEXT", "sign_proof"]
