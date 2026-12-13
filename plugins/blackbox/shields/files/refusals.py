"""Every Blackbox sandbox refusal the system protection helper reports live (G21.1; LOOP-001 cycle
39): the plugin's side of ``sandbox_refusal``.

The macOS helper reads each refusal a Blackbox profile tags (``blackbox:<kind>:<launch>``) from the
kernel's log and, once the watch-plan announces the kind (``api.watch_plan`` ``event_kinds``,
LES-226), posts it in the signed file-report as
``{"kind": "sandbox_refusal", "ts", "program", "pid", "refused": <kind label>, "path" | "host"}``.
Before, only a refusal inside a protected item reached the dashboard (``denied``). A refused internet
connection, keychain lookup, session socket or clipboard read was seen only in the log afterwards.

Each is checked (a bad one is dropped and counted, never failing the batch) and recorded as a
``sandbox_deny`` audit record on the agent its pid belongs to now (as ``denied`` is, KI-598). The
HELPER leaves out every refusal its protected-paths stream reads (it alone knows which paths that
is: watching on, the path existing, within its first 64), so one that arrives here is reported by
nothing else: inside a protected item it is recorded as File Shield's hit, of a file kept closed
for Blackbox as self-protection tamper, otherwise by its kind. The same refusal again within a
minute is a repeat, counted.

Usage::

    refusals.record(events, mode, owner_of_pid=tracker)   # answers how many were recorded
"""

from __future__ import annotations

import logging
import re
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence

from ..contract import ShieldMode

#: The event kinds the helper sends, and the plan announces: a refusal, and how many refusals of one
#: label it held back over its per-label budget (``{"refused": label, "count": n}``).
SANDBOX_REFUSAL = "sandbox_refusal"
SANDBOX_REFUSAL_HELD = "sandbox_refusal_held"
KINDS = (SANDBOX_REFUSAL, SANDBOX_REFUSAL_HELD)
#: The same refusal (pid, kind, target) again within this many seconds is a repeat: counted, not
#: recorded again (cycle 39 review: each refusal was an audit and protection-log entry).
REPEAT_SECONDS = 60
#: Most repeats remembered at once (the oldest are forgotten first).
MAX_REMEMBERED = 512
#: How often one label's held-back count becomes an audit record.
HELD_EVERY_SECONDS = 60
#: A refusal's kind label, as the profile tags it (``sbpl.tagged``): lowercase words and dashes.
_LABEL = re.compile(r"[a-z][a-z-]{0,31}")
MAX_TARGET_CHARS = 1024
logger = logging.getLogger(__name__)
#: Refusals dropped as malformed, counted for the log (never silently).
dropped = 0
#: Repeats of a recorded refusal within :data:`REPEAT_SECONDS`, counted.
repeats = 0
#: Held-back refusals per label, as the helper reported them (running totals).
held_back: dict[str, int] = {}
_seen: dict[tuple[int, str, str], float] = {}
_held_said: dict[str, float] = {}
_lock = threading.Lock()   # file reports may arrive on more than one request thread


def _checked(event: Any, now: float) -> Optional[tuple[str, str, str, str, int, float]]:
    """``(refused, path, host, program, pid, ts)``, or None for a malformed refusal."""
    from .changes import MAX_PROGRAM_CHARS, _pid_of
    if not isinstance(event, dict):
        return None
    refused, path, host = event.get("refused"), event.get("path", ""), event.get("host", "")
    program, ts = event.get("program", ""), event.get("ts", int(now))
    if not isinstance(refused, str) or not _LABEL.fullmatch(refused):
        return None
    if not isinstance(path, str) or (path and not path.startswith("/")) or len(path) > MAX_TARGET_CHARS or "\x00" in path:
        return None
    if not isinstance(host, str) or len(host) > MAX_TARGET_CHARS or any(ord(c) < 32 for c in host):
        return None
    if not isinstance(program, str) or len(program) > MAX_PROGRAM_CHARS or "\x00" in program:
        return None
    if type(ts) is not int or not 0 <= ts <= 4_102_444_800:
        return None
    return refused, path, host, program, _pid_of(event), float(min(ts, now))


def record(events: Sequence[Any], mode: ShieldMode, now: Optional[float] = None,
           owner_of_pid: Optional[Callable[[int], Any]] = None, self_protected: Sequence[str] = ()) -> int:
    """Records each well-formed refusal of *events* that is not a repeat (answers how many); takes the
    held-back counts. One inside a protected item, or of a file kept closed for Blackbox
    (*self_protected*), is recorded as that hit: the helper sends it here only when its own
    protected-paths stream does not read that path."""
    global dropped, repeats
    from ... import audit
    from .changes import PROTECTED, _inside_any, _owned, _owner, _scope
    from .protect import SANDBOX_AGENT, sandbox_hit, sandbox_refusal_hit, sandbox_self_hit
    now = time.time() if now is None else now
    recorded = 0
    for event in events:
        if isinstance(event, dict) and event.get("kind") == SANDBOX_REFUSAL_HELD:
            _take_held(event, now)
            continue
        checked = _checked(event, now)
        with _lock:
            if checked is None:
                dropped += 1
                logger.warning("a sandbox refusal from the helper was malformed and dropped (%d so far)", dropped)
                continue
            refused, path, host, program, pid, ts = checked
            key = (pid, refused, path or host)
            if now - _seen.get(key, -REPEAT_SECONDS) < REPEAT_SECONDS:
                repeats += 1
                continue
            _seen[key] = now
            while len(_seen) > MAX_REMEMBERED:
                _seen.pop(next(iter(_seen)))
        scope = _scope(path, mode) if path else None
        if path and _inside_any(path, self_protected):
            finding = sandbox_self_hit(path, program)   # self-protection tamper, as the denied stream records it
        elif scope is not None and scope[1] == PROTECTED:
            finding = sandbox_hit(scope[0], path, program)   # File Shield's hit, as the denied stream records it
        else:
            finding = sandbox_refusal_hit(refused, path or host, program)
        audit.record_for(SANDBOX_AGENT, event="sandbox_deny", findings=[finding.to_dict()],
                         detail={"decision": "block", "tool_name": program or "program",
                                 "tool_call_id": f"sandbox-refusal:{ts:.0f}:{pid}:{refused}", **_owned(_owner(owner_of_pid, pid))})
        recorded += 1
    return recorded


def _take_held(event: Mapping[str, Any], now: float) -> None:
    """Adds a held-back count to :data:`held_back`; at most once a minute per label it is logged as a
    warning, so a flood reads "312 internet refusals held back", never silence."""
    global dropped
    label, count = event.get("refused"), event.get("count")
    if not isinstance(label, str) or not _LABEL.fullmatch(label) or type(count) is not int or not 0 < count <= 10**9:
        dropped += 1
        return
    with _lock:
        held_back[label] = held_back.get(label, 0) + count
        total, say = held_back[label], now - _held_said.get(label, -HELD_EVERY_SECONDS) >= HELD_EVERY_SECONDS
        if say:
            _held_said[label] = now
    if say:
        logger.warning("the helper held back %d %s sandbox refusal(s) over its budget so far", total, label)


__all__ = ["KINDS", "SANDBOX_REFUSAL", "SANDBOX_REFUSAL_HELD", "held_back", "record"]
