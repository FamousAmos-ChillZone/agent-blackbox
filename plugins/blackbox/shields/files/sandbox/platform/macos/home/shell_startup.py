"""The person's shell startup files left open to an agent where ``shell-startup`` allows it (DEC-261; moved from
``profile.py`` unchanged). ``profile._write_closed`` calls it before rendering the never-list's write refusals.

Usage::

    without_shell_startup(places)   # places, minus the shell startup files and folders in its write and rename lists
"""

from __future__ import annotations

import os
from dataclasses import replace

from .......kernel import shell_path
from .......kernel.persistence_places import is_shell_startup
from ....places import Places

#: The permission whose allow puts it in ``Allowances.lifted`` and opens the files (DEC-261; Linux names the same).
SHELL_STARTUP_PERMISSION = "shell-startup"


def _not_shell_startup(paths: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(path for path in paths if not is_shell_startup(path))


def _pins_kept(paths: tuple[str, ...]) -> tuple[str, ...]:
    """Every rename pin but a shell startup FILE itself (``shell_path.STARTUP_FILES``, by its exact name, never a
    folder). WHY: a folder pin keeps a protected item inside it where its rule names it (the 1.9.1 re-review, G3:
    matching by name unpinned ``~/.config/fish`` above a protected file, and renaming the folder walked it out)."""
    return tuple(path for path in paths if os.path.basename(path) not in shell_path.STARTUP_FILES or os.path.isdir(path))


def without_shell_startup(places: Places) -> Places:
    """*places* without the shell startup files and folders in its write lists, and without the shell startup files'
    own rename pins (every folder pin stays, :func:`_pins_kept`)."""
    return replace(places, no_write_files=_not_shell_startup(places.no_write_files),
                   startup_files=_not_shell_startup(places.startup_files), startup_folders=_not_shell_startup(places.startup_folders),
                   startup_globs=_not_shell_startup(places.startup_globs), no_rename=_pins_kept(places.no_rename))


__all__ = ["SHELL_STARTUP_PERMISSION", "without_shell_startup"]
