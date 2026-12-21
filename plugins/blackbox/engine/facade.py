"""The ``Engine``: the one object the v1 handlers (and later the CLI) use over the existing packages.

Usage::

    engine = Engine(home=constants.blackbox_home(), port=bound_port)   # the port the server BOUND (J15)
    engine.health(instance_id=iid, key=key, nonce=n)                   # -> models.Health (signed when a nonce came)
    engine.check(models.CheckRequest(tool="bash", args={...}), agent="openclaw")   # -> models.Verdict
    engine.findings_recent(limit=20, cursor=None, agent=None)                       # -> Page[models.Finding]

Pattern: Facade. Each method calls ONE existing package entry (``guard``, ``audit``) and returns the
public records, so a handler never sees an internal shape. It keeps no copy of the settings (they change
while the engine runs; each call reads them through its package, as today). WHY the packages are imported
inside the methods: ``engine`` is imported to read the contract (spec generation, the drift tests), and
that must not load the guard. A failure is raised to the caller, never turned into an allow here: the
handler answers an error and the client's fail-open policy decides (design §4.8).
"""

from __future__ import annotations

import dataclasses
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Generic, Optional, TypeVar

from . import models
from .proof import sign_proof
from .verdicts import to_finding, to_verdict

API = "v1"
#: The most findings one page holds, and the most rows read to filter one agent's own.
MAX_PAGE, MAX_SCAN = 200, 5000
#: The longest an events read waits for the next event, and how often it looks (the log's head changes).
MAX_WAIT_SECONDS, WAIT_STEP_SECONDS = 25.0, 0.2
Item = TypeVar("Item")


@dataclass(frozen=True)
class Page(Generic[Item]):
    """One page of a list: its items and where the next page starts (None: there is none)."""

    items: tuple[Item, ...]
    next_cursor: Optional[str] = None


def _event(row: dict) -> models.Event:
    return models.Event(cursor=str(row["cursor"]), kind=str(row["kind"]), at=float(row.get("at") or 0.0),
                        ref=str(row.get("ref") or ""), summary=str(row.get("summary") or ""),
                        gap_from=row.get("gap_from"), gap_to=row.get("gap_to"))


def _offset(cursor: Optional[str]) -> int:
    return int(cursor) if cursor and cursor.isdigit() else 0


class Engine:
    """The engine's front. *home* is the Blackbox home it serves (named in its health answer); *port* is the
    port its server BOUND — the one its proofs sign, never a port a request names (Sara's J15: a proof for a
    port taken from the request would let a relay on another port pass)."""

    def __init__(self, home: Path, *, port: int):
        self.home, self.port = Path(home), int(port)

    def health(self, *, instance_id: str, key: str, nonce: str = "") -> models.Health:
        """The coarse health; with *nonce*, signed with the owner *key* for this engine's bound port."""
        from ..kernel import constants
        return models.Health(state="on", api=API, engine_version=constants.__version__, home=str(self.home),
                             instance_id=instance_id,
                             proof=sign_proof(key, nonce, self.port, instance_id) if nonce else None)

    def check(self, request: models.CheckRequest, *, agent: str = "") -> models.Verdict:
        """Judge one action with the same checks every agent gets, for the asking *agent* and folder."""
        from .. import guard
        return to_verdict(guard.tool_call_verdict(tool_name=request.tool, args=dict(request.args), cwd=request.cwd,
                                                  agent=agent))

    def findings_recent(self, *, limit: int = 20, cursor: Optional[str] = None,
                        agent: Optional[str] = None) -> Page[models.Finding]:
        """Findings newest first; for an *agent*, only the rows it made (looked for in the newest
        :data:`MAX_SCAN`), with no rule id."""
        from .. import audit
        limit, offset = max(1, min(int(limit), MAX_PAGE)), _offset(cursor)
        if agent is None:
            rows = audit.read_findings(limit=limit + 1, offset=offset)
        else:
            rows = [row for row in audit.read_findings(limit=MAX_SCAN, offset=0) if row.get("framework") == agent]
            rows = rows[offset:offset + limit + 1]
        more = len(rows) > limit
        items = tuple(to_finding(row) for row in rows[:limit])
        if agent is not None:   # an agent's view names no rule (Sara's S6: it would map the rules to probe)
            items = tuple(dataclasses.replace(item, rule="") for item in items)
        return Page(items, str(offset + limit) if more else None)

    def events_after(self, *, cursor: str = "", kinds: tuple[str, ...] = (), wait: float = 0.0,
                     agent: Optional[str] = None) -> Page[models.Event]:
        """The events after *cursor* (``kernel.event_log``: a gap first when its place is gone); with *wait*, up to
        that many seconds (at most :data:`MAX_WAIT_SECONDS`) for the next when there is none. *agent*: only its own."""
        from ..kernel import event_log
        page = event_log.after(cursor, kinds=kinds, agent=agent)
        if not page.items and cursor != "now" and wait > 0:
            deadline, seen, pause = time.monotonic() + min(wait, MAX_WAIT_SECONDS), event_log.stamp(), threading.Event()
            while time.monotonic() < deadline and event_log.stamp() == seen:
                pause.wait(WAIT_STEP_SECONDS)
            page = event_log.after(cursor, kinds=kinds, agent=agent)
        return Page(tuple(_event(row) for row in page.items), page.next_cursor)

    def finding(self, finding_id: str, *, agent: Optional[str] = None) -> Optional[models.Finding]:
        """One finding by its id (an agent: only its own, with no rule id); None when there is none."""
        from .. import audit
        for row in audit.read_findings(limit=MAX_SCAN, offset=0):
            if row.get("identifier") == finding_id and (agent is None or row.get("framework") == agent):
                found = to_finding(row)
                return dataclasses.replace(found, rule="") if agent is not None else found
        return None


__all__ = ["API", "Engine", "Page"]
