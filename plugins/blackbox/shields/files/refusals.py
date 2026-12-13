"""Every Blackbox sandbox refusal the system protection helper reports live (G21.1; LOOP-001 cycle
39): the plugin's side of ``sandbox_refusal``.

The macOS helper reads each refusal a Blackbox profile tags (``blackbox:<kind>:<launch>``) from the
kernel's log and, once the watch-plan announces the kind (``api.watch_plan`` ``event_kinds``,
LES-226), posts it in the signed file-report as
``{"kind": "sandbox_refusal", "ts", "program", "pid", "refused": <kind label>, "path" | "host"}``.
Before, only a refusal inside a protected item reached the dashboard (``denied``). A refused internet
connection, keychain lookup, session socket or clipboard read was seen only in the log afterwards.

Each is checked (a bad one is dropped and counted, never failing the batch), recorded as a
``sandbox_deny`` audit record on the agent its pid belongs to now (as ``denied`` is, KI-598), and
skipped when it falls inside a protected item: the ``denied`` stream reports that one already
(never twice).

Usage::

    refusals.record(events, mode, owner_of_pid=tracker)   # answers how many were recorded
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any, Callable, Optional, Sequence

from ..contract import ShieldMode

#: The event kind the helper sends, and the plan announces.
SANDBOX_REFUSAL = "sandbox_refusal"
#: A refusal's kind label, as the profile tags it (``sbpl.tagged``): lowercase words and dashes.
_LABEL = re.compile(r"[a-z][a-z-]{0,31}")
MAX_TARGET_CHARS = 1024
logger = logging.getLogger(__name__)
#: Refusals dropped as malformed, counted for the log (never silently).
dropped = 0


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
           owner_of_pid: Optional[Callable[[int], Any]] = None) -> int:
    """Records each well-formed refusal of *events* not inside a protected item (answers how many)."""
    global dropped
    from ... import audit
    from .changes import PROTECTED, _owned, _owner, _scope
    from .protect import SANDBOX_AGENT, sandbox_refusal_hit
    now = time.time() if now is None else now
    recorded = 0
    for event in events:
        checked = _checked(event, now)
        if checked is None:
            dropped += 1
            logger.warning("a sandbox refusal from the helper was malformed and dropped (%d so far)", dropped)
            continue
        refused, path, host, program, pid, ts = checked
        scope = _scope(path, mode) if path else None
        if scope is not None and scope[1] == PROTECTED:
            continue   # the denied stream reports a refusal inside a protected item (never twice)
        finding = sandbox_refusal_hit(refused, path or host, program)
        audit.record_for(SANDBOX_AGENT, event="sandbox_deny", findings=[finding.to_dict()],
                         detail={"decision": "block", "tool_name": program or "program",
                                 "tool_call_id": f"sandbox-refusal:{ts:.0f}:{pid}:{refused}", **_owned(_owner(owner_of_pid, pid))})
        recorded += 1
    return recorded


__all__ = ["SANDBOX_REFUSAL", "record"]
