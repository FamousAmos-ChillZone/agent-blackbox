"""An agent session's key: ``<agent>:<16 hex>``, the one spelling every part of Blackbox names a session by.

Usage::

    session_key("claude-code", raw_session_id, cwd)   # the key a hook event's session is recorded under

The agent's own session id is never stored as given: it is hashed with the agent's id, so two agents' ids can not
collide and the raw id does not spread. An agent that sends no session id is keyed on its folder and the day.
"""

from __future__ import annotations

import hashlib
import time


def session_key(agent: str, raw: str, cwd: str) -> str:
    """``<agent>:<16 hex>`` for the agent's session id (or, when it sends none, its folder + day): never stored as given."""
    seed = raw or f"{cwd}|{time.strftime('%Y-%m-%d')}"
    return f"{agent}:{hashlib.sha256(f'{agent}|{seed}'.encode('utf-8', 'surrogatepass')).hexdigest()[:16]}"


__all__ = ["session_key"]
