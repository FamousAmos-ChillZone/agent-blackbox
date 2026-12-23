"""macOS: who listens on a port and when it started, asked of the hook runner's own lookup, as the TypeScript client's
``src/platform/macos.ts`` does: one lookup for every client, not a second one here.

Usage (inside :mod:`blackbox.listener` only)::

    lookup_installed(home)       # whether <home>/agent-hooks has the lookup and an interpreter recorded to run it
    listener_of(9700, home)      # {"pid": 4242, "start": 1766400000} as a ListenerFound, or None

It runs ``<home>/agent-hooks/dashboard_lookup.py`` (the runner's ``agent_hooks/protect/platform/macos.py``, copied
beside it) with the interpreter Blackbox recorded for the hooks (``<home>/agent-hooks/judge-here.json``), isolated
(``-I -S``), with no environment of ours. WHY not this process's own Python: it is the caller's (an agent's), and
never ``/usr/bin/python3`` (on a Mac without the developer tools that one opens an install dialog). None means could
not tell (no answer in time, or an answer that is not the shape): the caller trusts nothing.

WHY only files this user or root owns and nobody else can write (the security review's AV1): the lookup is a program
this process runs, chosen by files on disk; if another user could change the folder, the script, the record naming
the interpreter or the interpreter itself (its target, through a venv's link), they could make the proof say what
they like. Such a lookup is not run, and the proof can not tell.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

#: How long one lookup may take (it lists this user's processes' sockets: a few milliseconds, plus Python's start).
LOOKUP_TIMEOUT_SECONDS = 2.0
RECORD_FILE = "judge-here.json"
LOOKUP_FILE = "dashboard_lookup.py"
#: The most of the record and the answer read.
MAX_BYTES = 64 * 1024


@dataclass(frozen=True)
class ListenerFound:
    """The one process listening on a port, and when it started (unix seconds)."""

    pid: int
    start: int


def _recorded_interpreter(folder: Path) -> str:
    try:
        with open(folder / RECORD_FILE, "rb") as handle:
            record = json.loads(handle.read(MAX_BYTES).decode("utf-8-sig"))
    except (OSError, ValueError):
        return ""
    listed = record.get("interpreters") if isinstance(record, dict) else None
    return next((each for each in listed or () if isinstance(each, str) and os.path.isabs(each)), "")


def _only_ours(path: Path) -> bool:
    """Whether *path* (followed through links) belongs to this user or root and no group or other may write it."""
    try:
        found = os.stat(path)
    except OSError:
        return False
    mine = os.getuid()   # windows-footgun: ok — this module is macOS's alone (listener.py calls it on darwin only)
    return found.st_uid in (mine, 0) and not found.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def lookup_installed(home: Path) -> bool:
    """Whether *home* has the hook runner's lookup and an interpreter recorded to run it, all of them files only this
    user or root can change (module doc)."""
    folder = Path(home) / "agent-hooks"
    interpreter = _recorded_interpreter(folder)
    return (bool(interpreter) and (folder / LOOKUP_FILE).is_file()
            and all(_only_ours(path) for path in (folder, folder / LOOKUP_FILE, folder / RECORD_FILE, Path(interpreter))))


def listener_of(port: int, home: Path) -> Optional[ListenerFound]:
    folder = Path(home) / "agent-hooks"
    interpreter, lookup = _recorded_interpreter(folder), folder / LOOKUP_FILE
    if not lookup_installed(home):
        return None
    try:
        out = subprocess.run([interpreter, "-I", "-S", str(lookup), str(int(port))], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=LOOKUP_TIMEOUT_SECONDS,
                             env={"PATH": "/usr/bin:/bin"}, check=False).stdout[:MAX_BYTES]
        lines = out.decode("utf-8", "replace").strip().split("\n")
        answer = json.loads(lines[-1] or "{}")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    pid, start = (answer.get("pid"), answer.get("start")) if isinstance(answer, dict) else (None, None)
    if type(pid) is int and type(start) is int:   # WHY type(): a JSON true is an int to isinstance
        return ListenerFound(pid, start)
    return None


__all__ = ["LOOKUP_FILE", "LOOKUP_TIMEOUT_SECONDS", "RECORD_FILE", "ListenerFound", "listener_of", "lookup_installed"]
