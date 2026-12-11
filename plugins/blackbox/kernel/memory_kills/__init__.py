"""Out-of-memory kills inside Blackbox's DKG node: the count, and the mark that says so (BB-028).

Live round 6 (4 GB): the kernel killed the node's graph store mid-sync and nothing in Blackbox
said so; the sync simply stopped moving. A kill is never silent now. On Linux the node's cgroup
counts every process the kernel killed in it, by any OOM killer — the unit's memory cap or the
whole machine running out (``memory.events`` ``oom_kill``; the node's store is its child, in the
same cgroup). ``sync`` reads that count on the dashboard's beat and hands it to :func:`note`,
which works out how many kills are NEW, keeps the running total in the mark
(``<BLACKBOX_HOME>/node-memory-kills.json``) and returns the new ones, so the caller records an
event for each. Health reads :func:`reason` and raises an alarm for :data:`REPORT_SECONDS` after
the last kill.

The cgroup's count starts at 0 whenever systemd creates the unit's cgroup again (a node restart
that emptied it), so a count from a cgroup other than the one on record, or one lower than the
last one seen, is all new. A kill whose cgroup was removed before the beat read it is not seen;
with ``OOMPolicy=continue`` (the installer's capped unit) the node, and so its cgroup, lives on.

Usage::

    new = note(cgroup_dir, oom_kill_count)     # kills since the last note (0: none)
    reason()                                   # "" or what health says
    alarms(reason())
"""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from typing import Optional

from .. import constants
from ..bounded_files import atomic_write, read_small_text

MARK_NAME = "node-memory-kills.json"
#: How long after the last kill health keeps the alarm up.
REPORT_SECONDS = 24 * 60 * 60
_MARK_MAX_BYTES = 4096
HINT = ("nothing to do if it stays rare: the node restarts its store and the sync carries on from "
        "where it was; if it repeats, close programs you do not need or give this machine more memory")


def mark_path(home: Optional[Path] = None) -> Path:
    return (home or constants.blackbox_home()) / MARK_NAME


def _read(home: Optional[Path]) -> dict:
    path = mark_path(home)
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return {}
        data = json.loads(read_small_text(str(path), _MARK_MAX_BYTES, nofollow=True) or "{}")
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _count(value: object) -> int:
    return value if type(value) is int and value >= 0 else 0


def note(cgroup: str, count: int, home: Optional[Path] = None, now: Optional[float] = None) -> int:
    """Record that the node's cgroup *cgroup* has counted *count* OOM kills; return how many are new.

    New is ``count`` minus the count last seen for the same cgroup, or all of ``count`` for a
    cgroup not on record or a count that went down (a fresh cgroup started again at 0)."""
    record = _read(home)
    seen = _count(record.get("seen"))
    same = record.get("cgroup") == cgroup and count >= seen
    new = count - seen if same else count
    if same and new == 0:
        return 0
    stamp = time.time() if now is None else now
    path = mark_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps({"cgroup": cgroup, "seen": count, "total": _count(record.get("total")) + new,
                                   "last_at": stamp if new else record.get("last_at")}) + "\n", mode=0o600)
    return new


def reason(home: Optional[Path] = None, now: Optional[float] = None) -> str:
    """What health says while the last kill is recent ("" otherwise): how many, and when the last was."""
    record = _read(home)
    last = record.get("last_at")
    total = _count(record.get("total"))
    stamp = time.time() if now is None else now
    if not total or not isinstance(last, (int, float)) or stamp - last > REPORT_SECONDS:
        return ""
    when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(last))
    return f"{total} kill{'s' if total != 1 else ''} so far, the last at {when}"


def alarms(why: str) -> list[tuple[str, str, str]]:
    """Health's ``(class, message, what to do)`` while a kill is recent (*why*: :func:`reason`)."""
    return [("action", f"the threat-graph node ran out of memory and the system stopped part of it ({why})",
             HINT)] if why else []


__all__ = ["HINT", "MARK_NAME", "REPORT_SECONDS", "alarms", "mark_path", "note", "reason"]
