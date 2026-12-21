"""The person's shell startup files left open to an agent where ``shell-startup`` allows it (DEC-261).
``profile._write_closed`` calls it before rendering the never-list's write refusals.

What opens is the shell's own start files, by full path (:func:`opened_paths`): ``shell_path.STARTUP_FILES``
in the person's home (zsh's, bash's, ``~/.profile``) and fish's ``~/.config/fish/config.fish``. Never an editor's
start files (``~/.vimrc``, ``~/.config/nvim``, ``~/.ipython`` …) and never a folder (fish's ``conf.d``): a folder
opened to writes lets new start files be created in it (the 1.9.1 re-review, G2). Every folder pin stays, so a
protected item inside a startup folder can not be renamed out from under its rule (G3); only an opened file's
own pin goes, so an atomic rewrite (written beside, renamed over, as ``sed -i`` does) works.

Usage::

    without_shell_startup(places)   # places, minus the shell's own start files in its write and rename lists
"""

from __future__ import annotations

import os
from dataclasses import replace
from typing import Optional

from .......kernel import shell_path
from ....places import Places

#: The permission whose allow puts it in ``Allowances.lifted`` and opens the files (DEC-261; Linux names the same).
SHELL_STARTUP_PERMISSION = "shell-startup"
#: fish's own start file, under the person's home (its ``conf.d`` folder stays closed).
FISH_CONFIG = ".config/fish/config.fish"


def opened_paths(home: Optional[str] = None) -> frozenset[str]:
    """The files the opening covers, in both spellings the profile names a path by (as given, and resolved)."""
    given = home or os.path.expanduser("~")
    names = (*shell_path.STARTUP_FILES, FISH_CONFIG)
    return frozenset(form for base in (given, os.path.realpath(given)) for name in names
                     for form in (os.path.normpath(os.path.join(base, name)), os.path.realpath(os.path.join(base, name))))


def without_shell_startup(places: Places, home: Optional[str] = None) -> Places:
    """*places* without :func:`opened_paths` in its write lists and their own rename pins; everything else stays."""
    opened = opened_paths(home)

    def kept(paths: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(path for path in paths if path not in opened)
    return replace(places, no_write_files=kept(places.no_write_files), startup_files=kept(places.startup_files),
                   startup_folders=kept(places.startup_folders), startup_globs=kept(places.startup_globs),
                   no_rename=kept(places.no_rename))


__all__ = ["FISH_CONFIG", "SHELL_STARTUP_PERMISSION", "opened_paths", "without_shell_startup"]
