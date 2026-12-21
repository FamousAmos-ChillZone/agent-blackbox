"""Where the engine is: its home folder, its record, and the owner key in it (design §3.1, §3.4).

Usage::

    home = home_from(explicit=None, environ=os.environ)   # None: ask the port (the client does)
    record = read_record(home)                             # EngineRecord, or EngineNotRunning
    key = read_owner_key(home)                             # "" when there is none this program may use

The engine writes ``engine.json`` (no secret) and ``dashboard-change.key`` (owner-only) in its home after
it holds its port. More than one home can exist for one person (a core install, a companion app's own
engine), so the home is chosen explicitly, from ``BLACKBOX_HOME``, or by asking the engine on the port —
and an answer from the port is only believed once the record in that home names the same port.

WHY a key file other users can read is never used: the key is the owner's whole change right; a file
with group or other bits set was not written by the engine (it writes 0600), so it is not trusted.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

from . import errors

RECORD_FILE = "engine.json"
KEY_FILE = "dashboard-change.key"
HOME_ENV, PORT_ENV = "BLACKBOX_HOME", "BLACKBOX_PORT"
DEFAULT_PORT = 9700
#: The most bytes read of either file (both are one short line).
MAX_FILE_BYTES = 4096


@dataclass(frozen=True)
class EngineRecord:
    """What the running engine wrote about itself in its home (``engine.json``)."""

    home: Path
    api: str
    engine_version: str
    port: int
    pid: int
    started_at: int
    instance_id: str


def home_from(explicit: Optional[os.PathLike] = None, environ: Mapping[str, str] = os.environ) -> Optional[Path]:
    """The engine home given explicitly or by ``BLACKBOX_HOME``; None when neither names one."""
    chosen = explicit if explicit is not None else environ.get(HOME_ENV, "").strip()
    return Path(chosen).expanduser() if chosen else None


def port_from(explicit: Optional[int] = None, environ: Mapping[str, str] = os.environ) -> int:
    """The port to ask when no home is known: explicit, else ``BLACKBOX_PORT``, else 9700."""
    if explicit is not None:
        return int(explicit)
    named = environ.get(PORT_ENV, "").strip()
    return int(named) if named.isdigit() else DEFAULT_PORT


def _read_small(path: Path) -> str:
    with open(path, "rb") as handle:
        return handle.read(MAX_FILE_BYTES).decode("utf-8-sig")


def read_record(home: Path) -> EngineRecord:
    """The record of the engine running from *home*; :class:`errors.EngineNotRunning` when there is none
    or it is not a record."""
    try:
        data = json.loads(_read_small(home / RECORD_FILE))
        return EngineRecord(home=home, api=str(data["api"]), engine_version=str(data["engine_version"]),
                            port=int(data["port"]), pid=int(data["pid"]), started_at=int(data["started_at"]),
                            instance_id=str(data["instance_id"]))
    except (OSError, ValueError, KeyError, TypeError) as failure:
        raise errors.EngineNotRunning(f"no running engine is recorded in {home}") from failure


def read_owner_key(home: Path) -> str:
    """The owner key in *home*, or "" when there is none this program may use: missing, refused (an agent's
    sandbox), not a regular file, not this user's, or readable by others."""
    path = home / KEY_FILE
    try:
        info = os.stat(path, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            return ""
        if hasattr(os, "getuid") and info.st_uid != os.getuid():  # windows-footgun: ok (guarded by hasattr)
            return ""
        return _read_small(path).strip()
    except OSError:
        return ""


__all__ = [
    "DEFAULT_PORT",
    "KEY_FILE",
    "RECORD_FILE",
    "EngineRecord",
    "home_from",
    "port_from",
    "read_owner_key",
    "read_record",
]
