"""The v1 operations of notifications (a companion app's move onto v1, contract item 6; DEC-298): parse the query or
the body as its public record, call the engine's notifications entries (``engine.notifications``), and answer the
record or the error.

Usage::

    NOTIFICATION_HANDLERS["notifications.feed"](call)   # -> a JSON response

Every one is the owner's (the route table's scopes; the router refuses an agent before a handler runs). A ``since``,
``limit`` or ``wait`` that is not a number, a lease without a holder or for seconds that are not finite, and a cursor
mark without a whole ``seq`` answer 400 ``invalid_request`` naming the field. A lease or a mark that would silence
Blackbox is held for the person (428), judged by the process that asks (``approval_routes.deliverer``). The policy is changed through
``settings.update`` (``change_handlers``).
"""

from __future__ import annotations

import math
from typing import Any, Callable, Optional

from ... import approvals, engine
from ..approval_routes import deliverer, is_companion
from . import answers
from .change_handlers import guarded, outcome, record
from .handlers import Call


def _number(call: Call, name: str, kind: type) -> Optional[float]:
    """The query's *name* read as *kind* (None when not given); a value that is not one raises ``BadRecord``."""
    raw = call.query.get(name)
    if raw in (None, ""):
        return None
    try:
        value = kind(raw)
    except (TypeError, ValueError, OverflowError):
        value = math.nan
    if not math.isfinite(value):   # WHY: a NaN wait would reach the feed's condition wait
        raise engine.models.BadRecord(f"{name} is a number", param=name)
    return value


def _feed(call: Call) -> Any:
    try:
        since, limit, wait = (_number(call, "since", int), _number(call, "limit", int), _number(call, "wait", float))
    except engine.models.BadRecord as bad:
        return answers.error(call.request, 400, "invalid_request", str(bad), param=bad.param)
    return answers.ok(call.front.notifications.feed(
        since=None if since is None else int(since),
        limit=engine.notifications.DEFAULT_LIMIT if limit is None else int(limit), wait=wait or 0.0))


def _silencing(call: Call, change: Callable[..., Any], asked: Any) -> Any:
    """*change* (the lease or the mark) for the process that asks: applied, held for the person, or refused."""
    asker = call.caller.asker
    try:
        return outcome(call, change(asked, deliverer(asker), lambda: is_companion(asker, approvals.STORE)))
    except engine.notifications.CallerUnverified as unknown:
        return answers.error(call.request, 403, "caller_unverified", str(unknown))
    except engine.models.BadRecord as bad:
        return answers.error(call.request, 400, "invalid_request", str(bad), param=bad.param)


def _lease(call: Call) -> Any:
    return _silencing(call, call.front.notifications.lease, record(call, engine.models.LeaseRequest))


def _delivered(call: Call) -> Any:
    return _silencing(call, call.front.notifications.mark_delivered, record(call, engine.models.DeliveredMark))


NOTIFICATION_HANDLERS: dict[str, Callable[[Call], Any]] = {name: guarded(work) for name, work in {
    "notifications.feed": _feed,
    "notifications.lease": _lease,
    "notifications.delivered": _delivered,
    "notifications.notifier": lambda call: answers.ok(call.front.notifications.notifier()),
    "notifications.test": lambda call: answers.ok(call.front.notifications.send_test()),
    "notifications.allow": lambda call: answers.ok(call.front.notifications.allow()),
}.items()}

__all__ = ["NOTIFICATION_HANDLERS"]
