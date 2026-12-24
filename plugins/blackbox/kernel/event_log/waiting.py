"""Events that could not go into the log yet, one small file each (what ``audit`` does for its records).

WHY: a writer waits only :data:`..LOCK_SECONDS` for the log's lock (an agent's hook must not stall), and it used to
drop the event when another process still held it (BB-PENDING-273d5e). Now the event is kept here, and whoever holds
the lock next — a writer, or a reader — puts it in the log.

Usage::

    event["entry"] = new_entry()                 # when it happens: its place in line
    keep(folder, event)                          # OSError when it can not be written
    for path, event in entries(folder): ...      # the oldest first; call it under the log's lock

An entry's name sorts by when it happened, and one process never hands out the same or an earlier moment twice, so a
writer's events stay in its order. The log keeps the name with the event: a file whose writer died before removing it
is known there and not written twice.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import time
from pathlib import Path

from ..bounded_files import atomic_write

_FOLDER = "waiting"
_SUFFIX = ".json"
_lock = threading.Lock()
_last_moment = 0
logger = logging.getLogger(__name__)


def new_entry() -> str:
    """The name of an event that happens now, after every one this process named before (also if the clock is set back)."""
    global _last_moment
    with _lock:
        _last_moment = max(time.time_ns(), _last_moment + 1)
        return f"{_last_moment:020d}-{os.getpid()}-{secrets.token_hex(4)}"


def keep(folder: Path, event: dict) -> None:
    """Keep *event* (its ``entry`` names it) until someone holds the log's lock. Written whole, for the owner only."""
    atomic_write(folder / _FOLDER / (event["entry"] + _SUFFIX), json.dumps(event), mode=0o600)


def _names(folder: Path) -> list[str]:
    try:
        return sorted(name for name in os.listdir(folder / _FOLDER) if name.endswith(_SUFFIX))
    except OSError:   # no such folder: nothing was ever kept
        return []


def kept_names(folder: Path) -> tuple[str, ...]:
    """The kept events' names, the oldest first (empty: none)."""
    return tuple(_names(folder))


def entries(folder: Path) -> list[tuple[Path, dict]]:
    """Every kept event with its file, the oldest first. One that can not be read stays for the next time, with a
    warning; one that is no event (only something other than Blackbox writes that) is set aside under another name."""
    found = []
    for name in _names(folder):
        path = folder / _FOLDER / name
        try:
            event = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(event, dict) or event.get("entry") != name.removesuffix(_SUFFIX):
                raise ValueError("not an event this log kept")
        except FileNotFoundError:
            continue
        except OSError as failure:
            logger.warning("blackbox: a kept event (%s) can not be read yet: %s", name, failure)
        except ValueError as failure:
            logger.warning("blackbox: a kept event (%s) is damaged and was set aside: %s", name, failure)
            _set_aside(path)
        else:
            found.append((path, event))
    return found


def _set_aside(path: Path) -> None:
    try:
        atomic_write(path.with_suffix(".damaged"), path.read_bytes(), mode=0o600)
        os.unlink(path)
    except OSError as failure:
        logger.warning("blackbox: a damaged kept event (%s) could not be set aside: %s", path.name, failure)


def remove(path: Path) -> None:
    """Remove a kept event that is in the log now; one that stays is recognised there by its name."""
    try:
        os.unlink(path)
    except OSError as failure:
        logger.debug("blackbox: a kept event's file (%s) stays: %s", path.name, failure)


__all__ = ["entries", "keep", "kept_names", "new_entry", "remove"]
