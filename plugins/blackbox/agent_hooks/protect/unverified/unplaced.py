"""A copy of an agent Blackbox can not place: the hook runner that sent the event is Blackbox's and an agent process ran it,
but that program is not the agent's own install as Blackbox recorded it (BB-057: Claude Code inside VS Code runs the
extension's own copy, ``~/.vscode/extensions/anthropic.claude-code-…/resources/native-binary/claude``).

It is treated as an agent OUTSIDE the sandbox (DEC-427): judged and recorded always, refused in Block when the person
sandboxes that agent. It is never trusted as the agent (LES-PENDING-40aed5; any program can be named ``claude``), so
:func:`outside` gives its event a session of its own — it can not end, refuse or mark a real one — and takes back its word
that it is sandboxed; :func:`remember` counts it apart from the agent's proven events, and :func:`recent` is what the status
says instead of "connected".

Usage::

    event = outside(event)                          # the event as the judge and the record take it
    remember(agent_state, now)                      # events._remember, in place of the proven counts
    recent(agent_state, "Claude Code", 900)         # the status detail, "" when none came in that many seconds
"""

from __future__ import annotations

import time
from typing import Any, Mapping

#: The event field, and the audit detail, that say an event came from such a copy.
FIELD = "unplaced_copy"
#: The agent state's own count of them.
_STATE = "unplaced"
_SESSION = "unplaced-copy:"


def outside(event: Mapping[str, Any]) -> dict[str, Any]:
    """*event* as one from outside the sandbox, in a session of its own."""
    return {**event, FIELD: True, "session": _SESSION + str(event.get("session") or ""), "sandboxed": False, "sandbox_profile": ""}


def remember(agent: dict[str, Any], now: float) -> None:
    """Count one such event in *agent*'s state row (never its ``last_event`` or ``events``)."""
    row = agent.get(_STATE) if isinstance(agent.get(_STATE), dict) else {}
    agent[_STATE] = {"last": now, "events": int(row.get("events", 0)) + 1}


def recent(agent: Mapping[str, Any], name: str, seconds: float) -> str:
    """What the status says of *name* when such a copy ran in the last *seconds*, else ""."""
    row = agent.get(_STATE)
    if not isinstance(row, dict) or time.time() - float(row.get("last") or 0) >= seconds:
        return ""
    return (f"A copy of {name} that Blackbox does not know (one an editor or an app brings along) ran outside its sandbox. "
            f"Its actions are checked and recorded, and refused in Block mode while {name} is set to run in the sandbox. "
            "Start it from a new terminal window instead.")


__all__ = ["FIELD", "outside", "recent", "remember"]
