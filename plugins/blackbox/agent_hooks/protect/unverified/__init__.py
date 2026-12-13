"""Hook events no hook runner was proven to send (DEC-144): answered, never recorded, only counted.

``POST /api/agent-hooks/event`` takes the dashboard's token, and any local program can get that
token. So the route records an event only when ``observe.sent_by_runner`` proves the agent's own
hook runner holds the connection it came in on. Any other event still gets its verdict — a
refusal still refuses, and answering stays fail-open — but nothing of it is kept as the agent's
activity: no state, session, sandboxed mark, audit row, instance or remembered answer, so such an
event does not make an agent read connected, sandboxed or done (LES-142). The limit of the proof
(a process the real agent started can still run the installed runner) is in ``observe/sender.py``.
It is counted per agent in
:data:`FILE`, and logged, so a program posting in an agent's name is seen (LES-226).

Usage::

    answer = unverified.answer("claude-code", verdict)   # the answer; the count follows on the recorder
    unverified.counts()                                  # {"claude-code": {"count": 3, "last": 1765...}}
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Mapping

from ....kernel import constants
from ....kernel.bounded_files import read_json_object, write_json_object
from .. import recorder

logger = logging.getLogger(__name__)

#: Per agent, how many such events came and when the last one did.
FILE = ("agent-hooks", "unverified-senders.json")
_lock = threading.Lock()


def answer(agent: str, verdict: Mapping[str, Any]) -> dict[str, Any]:
    """The answer to an event no runner was proven to send, as any event's answer but never
    ``recorded``; counted after it, on the recorder thread."""
    blocked = verdict.get("decision") == "block"
    recorder.submit(lambda: _count(agent))
    return {"decision": "block" if blocked else "allow", "message": verdict.get("message", "") if blocked else "",
            "findings": len(verdict.get("findings") or []), "recorded": False}


def counts() -> dict[str, Any]:
    """Every agent's count of such events (``{}`` when none came)."""
    return read_json_object(constants.blackbox_home().joinpath(*FILE)) or {}


def _count(agent: str) -> None:
    with _lock:
        data = counts()
        row = data.get(agent) if isinstance(data.get(agent), dict) else {}
        data[agent] = {"count": int(row.get("count", 0)) + 1, "last": time.time()}
        write_json_object(constants.blackbox_home().joinpath(*FILE), data, what="the count of unproven hook senders")
    logger.warning("blackbox agent hooks: an event in %s's name came from a process that is not its hook runner; not recorded", agent)
