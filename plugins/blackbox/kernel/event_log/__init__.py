"""The engine's event log: what happened, in order, for ``GET /api/v1/events`` (engine SDK design §5.4, P5).

Usage::

    emit("finding", "f-1", "a bad package", agent="codex")   # -> the event, or None when it could not be written
    after(cursor, kinds={"finding"}, limit=500)             # -> Page(items, next_cursor)
    after("now")                                            # no items; next_cursor is the head

Every event carries ``cursor`` (``<epoch>.<seq>``), ``kind``, ``at``, ``ref``, ``summary`` and ``agent`` (whose it
is, "" for none). Several processes write one log (the dashboard, every agent's hook through ``audit``): each
append takes ONE cross-process lock (``bounded_files.file_lock``) and the seq is handed out under it (LES-167).
The newest :data:`MAX_EVENTS` are kept; a reader whose cursor was trimmed, or whose epoch is gone (the log was
lost and started again), gets ONE ``gap`` event first, whatever kinds it asked for — never a silent skip
(LES-226). An event that can not be written is logged as a warning and never stops the caller: the record it
announces (a finding in the audit log) is kept regardless.
"""

from __future__ import annotations

import json
import logging
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

from .. import constants, protected_defaults
from ..bounded_files import append_line, atomic_write, file_lock, read_json_object, read_jsonl

#: The kinds the engine writes, each from the one place that makes it happen (BB-142): a finding (``audit``), an
#: agent's ask opened or answered (File Shield's request store), a change held for the person or answered
#: (``approvals``). ``gap`` is no written kind: a reader gets it. The contract's ``Event.kind`` is exactly these.
KINDS = ("finding", "ask.waiting", "ask.answered", "approval.waiting", "approval.done")
#: How each closing kind closed (``Event.outcome``; every other kind has none, ""): an ask ``answered`` by the person
#: or ``expired`` (nobody answered in time, a deny); a held change ``approved``, ``denied``, ``expired`` unanswered,
#: or ``dropped`` (more were waiting than the store keeps). WHY one closing event per way: a program waiting on
#: events must hear every ask and change close, however it closed.
OUTCOMES = {"ask.answered": ("answered", "expired"), "approval.done": ("approved", "denied", "expired", "dropped")}
#: The events kept; older ones are gone (a reader behind them gets a gap).
MAX_EVENTS = 5000
#: Trim when this many events were added since (trimming rewrites the file).
TRIM_EVERY = 500
#: The longest wait for the lock (another process appending) before the event is given up, with a warning.
LOCK_SECONDS = 0.5
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Page:
    """Events after a cursor and where the next page starts."""

    items: list
    next_cursor: str


def folder() -> Path:
    """Where the log lives: the kernel's one closed agent-record place (``protected_defaults.AGENT_EVENTS``), which the
    hooks and every sandbox profile close to agents, reads included (an agent sees only its own events, through the API)."""
    return constants.blackbox_home().joinpath(*protected_defaults.AGENT_EVENTS)


def _saved_head() -> Optional[tuple[str, int]]:
    """(epoch, seq) as head.json holds it, or None when there is no readable head."""
    head = read_json_object(folder() / "head.json") or {}
    epoch, seq = head.get("epoch"), head.get("seq")
    if isinstance(epoch, str) and epoch and isinstance(seq, int) and seq >= 0:
        return epoch, seq
    return None


def _head() -> tuple[str, int]:
    """(epoch, seq) of the log. Call it under the lock. A log with no head starts a new epoch at 0 and SAVES it:
    WHY — an epoch that was only returned would differ on the next read, and every cursor handed out from an
    empty log would come back as a gap (the review)."""
    saved = _saved_head()
    if saved is not None:
        return saved
    epoch = "e" + secrets.token_hex(4)
    atomic_write(folder() / "head.json", json.dumps({"epoch": epoch, "seq": 0}), mode=0o600)
    return epoch, 0


def _read_head() -> tuple[str, int]:
    """(epoch, seq) for a reader: the saved head, or — none yet — the one started (and saved) under the lock. When
    the folder can not be written or the lock stays held, an unsaved epoch is answered (fail-open) with a warning."""
    saved = _saved_head()
    if saved is not None:
        return saved
    try:
        folder().mkdir(parents=True, exist_ok=True)
        with file_lock(folder() / "lock", timeout_s=LOCK_SECONDS) as held:
            if held:
                return _head()
        reason = "the event log stayed locked"
    except OSError as failure:
        reason = str(failure)
    logger.warning("blackbox: the event log's head could not be saved: %s", reason)
    return "e" + secrets.token_hex(4), 0


def _append(event: dict, epoch: str, seq: int) -> None:
    append_line(folder() / "log.jsonl", json.dumps(event), mode=0o600)
    atomic_write(folder() / "head.json", json.dumps({"epoch": epoch, "seq": seq}), mode=0o600)
    if seq % TRIM_EVERY == 0:
        kept = [row for row in read_jsonl(folder() / "log.jsonl") if row.get("epoch") == epoch][-MAX_EVENTS:]
        atomic_write(folder() / "log.jsonl", "".join(json.dumps(row) + "\n" for row in kept), mode=0o600)


def emit(kind: str, ref: str = "", summary: str = "", *, agent: str = "", instance: str = "",
         outcome: str = "") -> Optional[dict]:
    """Append one event; return it, or None when it could not be written (a warning says so). *agent* is the agent
    type, *instance* the agent instance's session key it is about ("" when none): an agent reads only its own
    instance's events (U1). A kind not in :data:`KINDS` is refused (None, a warning): the contract names only what is
    sent."""
    if kind not in KINDS:
        logger.warning("blackbox: an event of unknown kind %r was not written", kind)
        return None
    if outcome not in OUTCOMES.get(kind, ("",)):
        logger.warning("blackbox: an event (%s) with outcome %r, which that kind has not, was not written", kind, outcome)
        return None
    try:
        folder().mkdir(parents=True, exist_ok=True)
        with file_lock(folder() / "lock", timeout_s=LOCK_SECONDS) as held:
            if not held:
                logger.warning("blackbox: an event (%s %s) was not written: the event log stayed locked", kind, ref)
                return None
            epoch, seq = _head()
            seq += 1
            event = {"epoch": epoch, "seq": seq, "cursor": f"{epoch}.{seq}", "kind": str(kind), "at": time.time(),
                     "ref": str(ref), "summary": str(summary)[:300], "agent": str(agent), "instance": str(instance)[:200],
                     "outcome": outcome}
            _append(event, epoch, seq)
            return event
    except OSError as failure:
        logger.warning("blackbox: an event (%s %s) was not written: %s", kind, ref, failure)
        return None


def _public(row: dict) -> dict:
    return {name: row.get(name) for name in ("cursor", "kind", "at", "ref", "summary", "agent", "outcome")}


def after(cursor: str, *, kinds: Iterable[str] = (), limit: int = 500, agent: Optional[str] = None,
          instance: Optional[str] = None) -> Page:
    """The events after *cursor* (``""``: the oldest kept; ``"now"``: none, and the head), at most *limit*; a gap
    first when *cursor*'s place was trimmed or its epoch is gone. *agent*: only that agent's events; *instance*: only
    that instance's (an event with no instance is no instance's)."""
    epoch, head = _read_head()
    if cursor == "now":
        return Page([], f"{epoch}.{head}")
    rows = [row for row in read_jsonl(folder() / "log.jsonl") if row.get("epoch") == epoch]
    cursor_epoch, _, seq_text = cursor.partition(".")
    start, gap = (int(seq_text) if seq_text.isdigit() else 0), None
    oldest = rows[0]["seq"] if rows else head + 1
    if cursor and cursor_epoch != epoch:
        start, gap = 0, (cursor, f"{epoch}.0")
    elif start < oldest - 1:
        start, gap = oldest - 1, (cursor or f"{epoch}.0", f"{epoch}.{oldest - 1}")
    wanted = set(kinds)
    items = [_public(row) for row in rows if row["seq"] > start and (not wanted or row["kind"] in wanted)
             and (agent is None or row.get("agent") == agent)
             and (instance is None or (bool(instance) and row.get("instance") == instance))][:limit]
    if gap:
        items.insert(0, {"cursor": gap[1], "kind": "gap", "at": time.time(), "ref": "", "agent": "",
                         "summary": "events behind this cursor can no longer be read", "gap_from": gap[0],
                         "gap_to": gap[1]})
    last = items[-1]["cursor"] if items and len(items) >= limit else f"{epoch}.{head}"
    return Page(items, last)


def stamp() -> Any:
    """What changes when an event is added (for a reader waiting for the next one)."""
    try:
        return (folder() / "head.json").stat().st_mtime_ns
    except OSError:
        return None


__all__ = ["KINDS", "MAX_EVENTS", "OUTCOMES", "TRIM_EVERY", "Page", "after", "emit", "folder", "stamp"]
