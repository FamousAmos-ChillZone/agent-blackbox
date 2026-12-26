"""Calls the engine answered at or after the moment their hook stopped waiting: what is recorded is what became of the call.

WHY (Linux live round, four agents at once on two CPUs): the engine's "allow" came after the hook had given up, judged the
call itself or refused it, and left its own record. The engine had recorded its answer by then, so the hook's record was
dropped as a repeat: 8 of 10 refused calls stood in the audit as "allow".

So such an answer is HELD, not recorded. The hook's record settles the call when it comes (``spool.replay``). When none comes
by :data:`SETTLE_SECONDS` after the hook's limit, no agent waits any more, and the engine's own outcome is recorded: an
event is never lost to the wait. Held in memory only, as an event that waits for the recorder is.

Usage::

    if not late_calls.hold(judged):                   # the engine, once it answered
        recorder.submit(...)
    held = late_calls.settle(event)                   # the hook's own record came: what the engine had judged, or None
    late_calls.settled(event)                         # a record of that call came before
    late_calls.due()                                  # after a replay: the held ones no record came for
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import TYPE_CHECKING, Any, Mapping, Optional

from ..unverified import unplaced

if TYPE_CHECKING:
    from ..events import Judged

#: An answer this close to the hook's limit may reach it too late: on a busy machine the bytes wait too.
HOLD_MARGIN_SECONDS = 1.0
#: How long after its limit a hook can still leave its record: every agent has stopped waiting for it by then
#: (``kernel.agent_hosts.HOOK_WAIT_SECONDS`` from its start, 6 s after this limit).
SETTLE_SECONDS = 8.0
#: The most calls held, and the most settled ones remembered; past it the oldest held is due at once.
MAX_CALLS = 1000

_Key = tuple[str, str, str, str]
_lock = threading.Lock()
_held: OrderedDict[_Key, Judged] = OrderedDict()
_settled: OrderedDict[_Key, None] = OrderedDict()


def _key(event: Mapping[str, Any]) -> _Key:
    return event["agent"], unplaced.own_session(event), event["tool_call_id"], event["event"]


def hold(judged: Judged) -> bool:
    """Whether *judged* is not to be recorded now: held, or settled already by the hook's own record."""
    event = judged.event
    if not event["tool_call_id"] or not event["answer_by"] or time.time() <= event["answer_by"] - HOLD_MARGIN_SECONDS:
        return False
    with _lock:
        if _key(event) not in _settled:
            _held[_key(event)] = judged
    return True


def settle(event: Mapping[str, Any]) -> Optional[Judged]:
    """The hook's own record of *event*'s call came: what the engine held for it (None: nothing), held no more."""
    if not event["tool_call_id"]:
        return None
    with _lock:
        _settled[_key(event)] = None
        while len(_settled) > MAX_CALLS:
            _settled.popitem(last=False)
        return _held.pop(_key(event), None)


def settled(event: Mapping[str, Any]) -> bool:
    with _lock:
        return _key(event) in _settled


def due() -> list[Judged]:
    """The held calls no record came for in time, oldest first, held no more."""
    now = time.time()
    with _lock:
        extra = len(_held) - MAX_CALLS
        keys = [key for place, (key, judged) in enumerate(_held.items())
                if place < extra or now > judged.event["answer_by"] + SETTLE_SECONDS]
        return [_held.pop(key) for key in keys]


def reset() -> None:
    """Forget every call (tests)."""
    with _lock:
        _held.clear()
        _settled.clear()


__all__ = ["HOLD_MARGIN_SECONDS", "MAX_CALLS", "SETTLE_SECONDS", "due", "hold", "reset", "settle", "settled"]
