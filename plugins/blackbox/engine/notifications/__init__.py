"""The engine's notifications entries (engine SDK: a companion app's move onto v1, contract item 6; DEC-298): the ONE
feed both deliverers read, the delivery lease, the delivered cursor, the notifier and its test, as public records.
``Engine.notifications`` is this module.

Usage::

    engine.notifications.feed(since=None, limit=100, wait=0)         # -> models.NotificationFeed
    engine.notifications.lease(models.LeaseRequest(holder="companion", seconds=30))   # -> models.NotificationLease
    engine.notifications.mark_delivered(models.DeliveredMark(seq=7))  # -> models.DeliveredCursor
    engine.notifications.notifier(); engine.notifications.allow(); engine.notifications.send_test()

Each is exactly what the dashboard's ``/api/notifications/*`` route does (``notify``'s entry): the feed after the
delivered cursor unless ``since`` is given, held up to :data:`MAX_WAIT_SECONDS` when nothing is new; a lease claim that
takes the lease over from any holder, capped at ``notify``'s 120 s, 0 giving it up; a cursor that only moves forward; a
test notification only on an installed Blackbox, through the notifier's own seam. A lease without a holder, or for
seconds that are not a finite number, is refused (``models.BadRecord``, the handler's 400). The policy is read and
changed with the settings (``configuration``), judged as the dashboard's Save.
"""

from __future__ import annotations

import math
import time
from typing import Any, Mapping, Optional

from .. import models

#: The longest a feed read waits for a new notice (the old long-poll's bound).
MAX_WAIT_SECONDS = 25.0
#: The most characters of a lease holder's name kept (the old route's cut).
MAX_HOLDER_CHARS = 40
#: The notices one feed read answers when no limit is given.
DEFAULT_LIMIT = 100


def _notice(row: Mapping[str, Any]) -> models.Notice:
    """One feed row (``notify.rows``) as the public record: every field kept, its ``ts`` as ``at``."""
    text = {name: str(row.get(name) or "") for name in ("category", "kind", "level", "title", "body", "detail", "agent",
                                                         "agent_name", "instance", "project", "held", "delivery")}
    return models.Notice(id=str(row.get("id") or ""), seq=int(row.get("seq") or 0), at=float(row.get("ts") or 0),
                         deliver=bool(row.get("deliver", True)), **text)


def feed(*, since: Optional[int] = None, limit: int = DEFAULT_LIMIT, wait: float = 0.0) -> models.NotificationFeed:
    """The notices after *since* (default: after the delivered cursor, what nobody has shown yet), oldest first, at most
    *limit* (``notify`` caps it); with *wait* seconds, held until the feed passes that point or the time is up."""
    from ... import notify
    after = notify.delivered() if since is None else int(since)
    seconds = min(max(float(wait), 0.0), MAX_WAIT_SECONDS)
    if seconds and after >= notify.top():
        notify.wait(after, seconds)
    return models.NotificationFeed(top=notify.top(), delivered=notify.delivered(), holder=notify.holder(),
                                   notices=tuple(_notice(row) for row in notify.rows(max(after, 0), int(limit))))


def lease(request: models.LeaseRequest) -> models.NotificationLease:
    """*request.holder* shows the feed for *request.seconds* (``notify.claim``: capped, 0 gives it up)."""
    from ... import notify
    holder = request.holder[:MAX_HOLDER_CHARS]
    if not holder:
        raise models.BadRecord("holder is required", param="holder")
    if not math.isfinite(request.seconds):
        raise models.BadRecord("seconds must be a finite number", param="seconds")
    granted = notify.claim(holder, request.seconds)
    return models.NotificationLease(holder=notify.holder(), seconds=float(granted),
                                    until=time.time() + granted if granted else None, delivered=notify.delivered())


def mark_delivered(mark: models.DeliveredMark) -> models.DeliveredCursor:
    from ... import notify
    return models.DeliveredCursor(delivered=notify.mark_delivered(mark.seq))


def _state(status: Any) -> models.NotifierState:
    return models.NotifierState(kind=str(status.kind), available=bool(status.available),
                                permission=str(status.permission), detail=str(status.detail),
                                settings=str(status.settings), settings_label=str(status.settings_label),
                                can_ask=bool(status.can_ask), screen_hidden=bool(status.screen_hidden))


def notifier() -> models.NotifierState:
    from ... import notify
    return _state(notify.notifier_status())


def allow() -> models.NotifierState:
    """The person's click: the system asks them whether Blackbox may notify them (only when it has not asked yet)."""
    from ... import notify
    return _state(notify.request_permission())


def send_test() -> models.NotificationTest:
    from ... import notify
    delivery = notify.send_test()
    return models.NotificationTest(sent=delivery.reached_system,
                                   delivery=models.NotificationDelivery(outcome=str(delivery.outcome),
                                                                        detail=str(delivery.detail)),
                                   notifier=_state(notify.notifier_status()))


__all__ = ["DEFAULT_LIMIT", "MAX_HOLDER_CHARS", "MAX_WAIT_SECONDS", "allow", "feed", "lease", "mark_delivered",
           "notifier", "send_test"]
