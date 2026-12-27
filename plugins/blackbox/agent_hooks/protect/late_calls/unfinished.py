"""The checks that ended with their hook's patience, finished for the record: one at a time, while no hook waits for an answer.

WHY finished at all: an agent can pad a command until its check outlasts the hook. The call is refused, and without its check the
record would not say that it tried to switch Blackbox off: not in its row, on the protection log or in the tamper counts.
WHY later: beside the agent's next try it would slow that one until it is refused too (BB-259, LES-380). So a hook that asks
ends it, and it starts again when none waits; after :data:`FINISH_WITHIN_SECONDS` it runs to its end whoever asks.

The call stays held (:mod:`..late_calls`) until its verdict is there, and its hook's note waits with it (``spool.waiting``).

Pattern: **Active Object** (one daemon thread with a queue), like ``recorder``.

Usage::

    with answering(): ...      # a hook waits for what is done here
    finish(held, "block")      # returns at once; the held call has its verdict later (``late_calls.unchecked`` is None then)
    settle(5.0)                # tests: wait until all are finished
"""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from dataclasses import replace
from typing import TYPE_CHECKING, Iterator, NamedTuple, Optional

from ....kernel import action_context
from .. import late_calls
from .unanswered import checked_now

if TYPE_CHECKING:
    from ..events import Judged

logger = logging.getLogger(__name__)

#: How long a check gives way to hooks that ask: on a computer where one always asks, a refusal is recorded this much later.
FINISH_WITHIN_SECONDS = 60.0
#: Said on the row of a call whose check failed.
NOT_CHECKED = "this action was refused before it was checked, and could not be checked afterwards"


class _Unfinished(NamedTuple):
    held: Judged
    mode: str
    until: float


_changed = threading.Condition()   # guards the three below
_todo: dict[int, _Unfinished] = {}   # by the held call's identity (it is kept here, so the id stays its own), oldest first
_state: dict[str, int] = {"asking": 0}
_worker: dict[str, Optional[threading.Thread]] = {"thread": None}


@contextlib.contextmanager
def answering() -> Iterator[None]:
    """A hook waits for what is done inside this block."""
    _count(1)
    try:
        yield
    finally:
        _count(-1)


def _count(change: int) -> None:
    with _changed:
        _state["asking"] += change
        _changed.notify_all()


def finish(held: Judged, mode: str) -> None:
    """Check the *held* call to its end when no hook waits, in *mode*. Asked again for the same call: nothing more."""
    with _changed:
        if id(held) in _todo:
            return
        _todo[id(held)] = _Unfinished(held, mode, time.monotonic() + FINISH_WITHIN_SECONDS)
        thread = _worker["thread"]
        if thread is None or not thread.is_alive():
            thread = _worker["thread"] = threading.Thread(target=_loop, name="blackbox-agent-hooks-unfinished", daemon=True)   # health: allow HX012 -- one worker for every agent's calls: each brings its own mode
            thread.start()
        _changed.notify_all()


def settle(timeout: float) -> bool:
    """Wait until every check is finished (True), or *timeout* seconds (False)."""
    with _changed:
        return _changed.wait_for(lambda: not _todo, timeout)


def _gives_way(until: float) -> bool:
    return _state["asking"] > 0 and time.monotonic() < until


def _next() -> _Unfinished:
    """The oldest one, once no hook waits or its time is up."""
    with _changed:
        while True:
            first = next(iter(_todo.values()), None)
            if first is not None and not _gives_way(first.until):
                return first
            _changed.wait(None if first is None else max(0.0, first.until - time.monotonic()))


def _finished(one: _Unfinished) -> Judged:
    try:
        with action_context.ends_when(lambda: _gives_way(one.until)):
            return checked_now(replace(one.held, unchecked=one.mode))
    except Exception:   # health: allow BLE001 -- the refusal is recorded, and says that it was not checked
        logger.warning("blackbox: a call refused unchecked could not be checked for the record", exc_info=True)
        return replace(one.held, unchecked="", notes=(NOT_CHECKED,))


def _loop() -> None:
    while True:
        one = _next()
        try:
            judged = _finished(one)
        except action_context.NobodyWaits:
            continue   # a hook asked: from the start when none waits
        late_calls.checked(one.held, judged)
        with _changed:
            _todo.pop(id(one.held), None)
            _changed.notify_all()


__all__ = ["FINISH_WITHIN_SECONDS", "NOT_CHECKED", "answering", "finish", "settle"]
