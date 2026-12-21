"""Blackbox's PATH block in the person's shell startup files: put there, kept there, and every putting-back recorded.

The block (``kernel.shell_path``) puts the agent launchers first on PATH, so an agent started from a terminal starts
inside the sandbox. :func:`keep_on_path` writes it at each sandbox sync and, once Blackbox had put it there before
(:func:`marker`), records a restoration when it was gone or changed (:func:`restorations`, read by File Shield's
alerts). This module is the one writer of that record.

Usage::

    keep_on_path(launcher_dir())   # at each sandbox sync
    restorations()                 # [{"ts", "files"}], newest first
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from ....kernel import shell_path
from ....kernel.bounded_files import atomic_write
from .layout import home

#: How many PATH-block restorations are kept for File Shield's alerts.
MAX_RESTORATIONS = 20


def marker() -> Path:
    """Written once Blackbox has put its block on PATH: a block missing AFTER that was removed."""
    return home() / "on-path"


def _restorations_path() -> Path:
    return home() / "path-restored.json"


def keep_on_path(folder: Path) -> None:
    """Puts the block on PATH; when Blackbox had put it there before and it is gone or changed, the
    restoration is recorded for File Shield's alerts (an agent or a program undid it)."""
    on_path = marker()
    # Only a block that is gone or changed is a restoration: lines the person adds around a whole
    # block change nothing (add() leaves the file alone), and Blackbox's own older block is an upgrade.
    was_on, whole, upgrade = on_path.is_file(), shell_path.intact(folder), shell_path.upgradable(folder)
    changed = shell_path.add(folder)
    if changed and was_on and not whole and not upgrade:
        _record_restoration([str(path) for path in changed])
    if not was_on:
        on_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(on_path, "1\n", mode=0o644)


def _record_restoration(files: list[str]) -> None:
    rows = [{"ts": time.time(), "files": files}] + restorations()
    atomic_write(_restorations_path(), json.dumps(rows[:MAX_RESTORATIONS]), mode=0o644)


def restorations() -> list[dict[str, Any]]:
    """The times File Shield put the PATH block back, newest first: ``[{"ts", "files"}]``."""
    try:
        rows = json.loads(_restorations_path().read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    return [row for row in rows if isinstance(row, dict) and isinstance(row.get("files"), list)] if isinstance(rows, list) else []


__all__ = ["MAX_RESTORATIONS", "keep_on_path", "marker", "restorations"]
