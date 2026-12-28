"""Change a file that belongs to the PERSON (an agent's settings, a shell's start file) without ever losing it.

Another program writes these files too, and many write in place: the file is empty, then half there, then whole. Read in
that moment it looks like a file without Blackbox's part, and Blackbox's copy of it, renamed over it, took the rest away
(2026-12-27: an upgrade lost the person's mode, protected folders and rules that way). So a writer says what it read, and:

* a file changed less than :data:`STILL_SECONDS` ago is waited for: its writer may not be done;
* a file that no longer holds what was read is left as it is (:class:`ChangedMeanwhile`): read it again, or try later;
* the write is one rename, onto the file a link points to, and keeps the file's permission bits.

Usage::

    seen = read_bytes(path)                   # None: not there
    replace_as_read(path, new_text, seen)     # raises ChangedMeanwhile (an OSError): nothing was written
"""

from __future__ import annotations

import errno
import os
import stat
import time
from pathlib import Path
from typing import Optional

from .atomic_write import atomic_write

#: How long a file must have been left alone before it counts as whole. WHY this much: an in-place writer hands its text
#: over in pieces, milliseconds apart (a 2,400-line config: under 0.2 s between two on a busy machine).
STILL_SECONDS = 0.5
#: The longest a write waits for a file that keeps changing.
WAIT_SECONDS = 5.0
#: The files this process renamed into place itself, as they were then: whole by construction, never waited for.
_written_here: dict[str, tuple[int, ...]] = {}


class ChangedMeanwhile(OSError):
    """The person's file is not what was read any more: nothing was written."""


def read_bytes(path: Path) -> Optional[bytes]:
    """What *path* holds now; None when it is not there. Raises OSError when that can not be told."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _stamp(path: Path) -> Optional[tuple[int, ...]]:
    try:
        facts = os.stat(path)
    except FileNotFoundError:
        return None
    return facts.st_dev, facts.st_ino, facts.st_size, facts.st_mtime_ns


def _wait_until_still(path: Path) -> None:
    """Return once *path* was left alone for :data:`STILL_SECONDS` (at once for an older or a missing file)."""
    until, stamp = time.monotonic() + WAIT_SECONDS, _stamp(path)
    while stamp is not None and stamp != _written_here.get(str(path)):
        left = STILL_SECONDS - max(0.0, time.time() - stamp[-1] / 1e9)
        if left <= 0:
            return
        if time.monotonic() > until:
            raise ChangedMeanwhile(errno.EBUSY, "another program keeps changing it, so it was not changed", str(path))
        time.sleep(left)
        now = _stamp(path)
        if now == stamp:
            return
        stamp = now


def check_as_read(path: Path, seen: Optional[bytes]) -> None:
    """Raise :class:`ChangedMeanwhile` unless *path* is still, and holds what was read (*seen*; None: it was not there)."""
    _wait_until_still(path)
    if read_bytes(path) != seen:
        raise ChangedMeanwhile(errno.EBUSY, "another program changed it meanwhile, so it was not changed", str(path))


def replace_as_read(path: Path, text: str | bytes, seen: Optional[bytes], *, follow: bool = True) -> None:
    """Put *text* in the person's file *path*, which held *seen* when it was read (None: it was not there).
    *follow*: write the file a link points to (the link stays); False refuses a link."""
    if not follow and path.is_symlink():
        raise ChangedMeanwhile(errno.ELOOP, "it is a link now, so it was not changed", str(path))
    target = Path(os.path.realpath(path))
    check_as_read(target, seen)
    mode = None if seen is None else stat.S_IMODE(os.stat(target).st_mode)
    atomic_write(target, text, mode=mode, check=lambda: _same(target, seen))
    if mode is not None and stat.S_IMODE(os.stat(target).st_mode) != mode:
        os.chmod(target, mode)   # the umask cut it
    _written_here[str(target)] = _stamp(target) or ()


def _same(target: Path, seen: Optional[bytes]) -> None:
    if read_bytes(target) != seen:   # the last look, right before the rename
        raise ChangedMeanwhile(errno.EBUSY, "another program changed it meanwhile, so it was not changed", str(target))
