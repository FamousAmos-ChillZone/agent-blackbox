"""What a namespace call answers besides a record: a :class:`Page` of a list, and a :class:`Change`.

Usage::

    page = bb.findings.recent(limit=20)          # Page[Finding]: .items, .next_cursor, .total
    change = bb.settings.update(mode="audit")    # Change: applied at once, or held for the person
    if not change.applied:
        change = change.wait(timeout=120)        # resends the same change once the person said yes

WHY a module of their own: they are the answer shapes every namespace shares (and the event stream's pages),
not one namespace's operations.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable, Generic, Optional, TypeVar

from . import errors, models
from .transport import Answer

Record = TypeVar("Record")
#: How often ``Change.wait`` asks how the person answered.
POLL_SECONDS = 0.5


@dataclass(frozen=True)
class Page(Generic[Record]):
    """One page of a list: its records, and the cursor of the next page (None: this is the last)."""

    items: tuple[Record, ...]
    next_cursor: Optional[str] = None
    #: How many there are in all, when the engine can tell it exactly (the owner's findings); else None.
    total: Optional[int] = None


@dataclass(frozen=True)
class Change(Generic[Record]):
    """The result of a change: ``applied`` with the new ``value``, or held with its ``approval``."""

    applied: bool
    value: Optional[Record] = None
    approval: Optional[models.Approval] = None
    _ask: Optional[Callable[[str], models.Approval]] = None
    _resend: Optional[Callable[[], Change[Record]]] = None

    def wait(self, timeout: float = 120.0, poll_every: float = POLL_SECONDS) -> Change[Record]:
        """Wait for the person: resend the same change once they said yes and return it applied;
        :class:`errors.ApprovalDenied` / :class:`errors.ApprovalExpired` when they said no or it ran
        out; this held change again when *timeout* passes first."""
        if self.applied or self.approval is None or self._ask is None or self._resend is None:
            return self
        deadline, pause = time.monotonic() + timeout, threading.Event()
        while True:
            state = self._ask(self.approval.id).state
            if state == "approved":
                return self._resend()
            if state == "denied":
                raise errors.ApprovalDenied(f"the person refused: {self.approval.summary}")
            if state == "expired":
                raise errors.ApprovalExpired(f"nobody answered in time: {self.approval.summary}")
            if time.monotonic() >= deadline:
                return self
            pause.wait(poll_every)


def _page(answer: Answer, record: type) -> Page:
    body = answer.body if isinstance(answer.body, dict) else {}
    total = body.get("total")
    return Page(tuple(record.from_json(item) for item in body.get("items") or ()), body.get("next_cursor"),
                total if isinstance(total, int) and not isinstance(total, bool) else None)


__all__ = ["POLL_SECONDS", "Change", "Page"]
