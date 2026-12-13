"""The folders kept in place above a closed file, made when they are missing (Ivan's HIGH, its rename
form; LOOP-001 cycle 41). The macOS twin of Linux's ``placeholders``, folders only.

The profile refuses a folder kept in place (``Places.no_rename``: every folder above a hook place, an
own place, a protected item) being unlinked, renamed away or created as a symlink. But Seatbelt can
not tell a folder RENAMED IN from one made with ``mkdir``: both are a create at that path. So while
such a folder is missing (``~/.cursor`` before Cursor is installed, ``~/.config/opencode/plugin``),
an agent could build a real folder elsewhere with a closed file inside and rename it into place.
The host would then load the file through its closed name, outside the sandbox.

Blackbox makes every missing one, in the person's home only (empty, mode 0700), so there is nothing
to rename onto: replacing an existing folder needs it unlinked, which is refused. Each one made is
recorded (:data:`MANIFEST`) so an uninstall (:func:`remove`) takes back those still empty, nothing else.

Usage::

    made = ensure(places, home, manifest)   # the folders created now
    gone = remove(manifest)                 # uninstall: the still-empty ones, deepest first
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from ......kernel.bounded_files import atomic_write, read_small_text
from ...places import Places

MANIFEST = "kept-folders.json"
MAX_MANIFEST_BYTES = 256 * 1024


def _inside(path: str, home: str) -> bool:
    return path.startswith(home.rstrip("/") + "/")


def wanted(places: Places, home: str) -> list[str]:
    """The folders kept in place inside *home* that are missing now, outermost first."""
    return sorted({folder for folder in places.no_rename if _inside(folder, home) and not os.path.lexists(folder)},
                  key=lambda folder: folder.count("/"))


def recorded(manifest: Path) -> list[str]:
    try:
        rows = json.loads(read_small_text(str(manifest), MAX_MANIFEST_BYTES) or "[]")
    except ValueError:
        return []
    return [row for row in rows if isinstance(row, str)] if isinstance(rows, list) else []


def ensure(places: Places, home: str, manifest: Path) -> list[str]:
    """Makes each missing kept folder (and the missing ones above it inside *home*); records them.
    Fail-open: one that can not be made is skipped (the profile still refuses a link there)."""
    made: list[str] = []
    for folder in wanted(places, home):
        missing, here = [], folder
        while _inside(here, home) and not os.path.lexists(here):
            missing.append(here)
            here = os.path.dirname(here)
        for each in reversed(missing):
            try:
                os.mkdir(each, 0o700)
                made.append(each)
            except FileExistsError:
                continue
            except OSError:
                break
    if made:
        atomic_write(manifest, json.dumps(list(dict.fromkeys(recorded(manifest) + made))), mode=0o644)
    return made


def remove(manifest: Path) -> list[str]:
    """Uninstall: takes back every recorded folder that is still an empty folder (deepest first),
    then the manifest. Never follows a link, never removes anything with content."""
    gone = []
    for path in sorted(recorded(manifest), key=lambda each: each.count("/"), reverse=True):
        try:
            if stat.S_ISDIR(os.lstat(path).st_mode) and not os.listdir(path):
                os.rmdir(path)
                gone.append(path)
        except OSError:
            continue
    manifest.unlink(missing_ok=True)
    return gone


__all__ = ["MANIFEST", "ensure", "recorded", "remove", "wanted"]
