"""The dashboard's change token, where Blackbox's OWN programs read it — never through the dashboard — and the
read-only view's key beside it.

The running dashboard writes it here (``dashboard.session_gate``), owner-only, as a key file in
Blackbox's home: both layers refuse it to agents (``*.key``: the hooks refuse a read, the sandbox
denies it). Blackbox's CLI (``blackbox approve``, ``blackbox stop``), the companion link and the root
helper read it; ``/api/session`` gives it only to a browser the person paired (M-A7 / X1).

The viewer key (``engine.viewer_token(token)``, derived one way: it reads only the routes listed for the
dashboard's read-only view, never the owner's; DEC-332) is written beside it in the same step, owner-only, for the
view's proxy to read. It is refused to agents by the same ``*.key`` place list as the change key (one list, LES-137),
and no CLI prints it.

Usage::

    write(token)           # the dashboard, once its port is bound ...
    write_viewer(viewer)   # ... and in the same step, the read-only view's key (each file written whole)
    read()                 # "" when no dashboard has written one
"""

from __future__ import annotations

from pathlib import Path

from .. import constants
from ..bounded_files import atomic_write

#: The files, in Blackbox's home: the change token's and the read-only view's key's.
FILE, VIEWER_FILE = "dashboard-change.key", "dashboard-viewer.key"


def path() -> Path:
    return constants.blackbox_home() / FILE


def write(token: str) -> None:
    atomic_write(path(), token + "\n", mode=0o600)


def write_viewer(viewer: str) -> None:
    """The read-only view's key, owner-only, replaced whole (a reader never sees half a key)."""
    atomic_write(constants.blackbox_home() / VIEWER_FILE, viewer + "\n", mode=0o600)


def read() -> str:
    try:
        return path().read_text(encoding="utf-8-sig").strip()
    except OSError:
        return ""


__all__ = ["FILE", "VIEWER_FILE", "path", "read", "write", "write_viewer"]
