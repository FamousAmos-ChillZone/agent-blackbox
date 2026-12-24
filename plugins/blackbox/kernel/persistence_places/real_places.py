"""The persistence places as the system resolves them, and the hooks' reading of them kept until
something it read from the disk changes (BB-147).

:func:`with_real_spellings` puts each place beside the path the system resolves it to. Resolving
every OS's ~240 places costs 60-140 ms, too slow for the hook's hot path, so :class:`KeptReading`
keeps one reading per key (Memo pattern) with a :class:`Consulted` record of what it read from the
disk, each stamped BEFORE it is read: every entry looked up on the way to every place, through every
link (so a link in a folder on neither the place's path nor its real path — ``~/.config`` ->
``hop/link`` -> ``first`` — is recorded too), every folder it listed and every file it read. A later
call stamps the record again (about 0.1 ms) and answers the kept reading while every stamp is the
same; a rename, a replaced or new entry, a link pointed elsewhere, a mount, a new listed entry or an
edited file changes one, and the reading is worked out again. No time window. A change time can
not be set back by the person or an agent (``touch`` sets only the other times).

Usage::

    with_real_spellings(["/etc/crontab"])   # ("/etc/crontab", "/private/etc/crontab") on macOS
    kept = KeptReading()
    value = kept.get(key, lambda seen: work_out(seen))   # work_out records what it reads: seen.folder(path), seen.file(path)
"""

from __future__ import annotations

import glob
import os
import stat
import sys
import threading
from typing import Callable, Generic, Hashable, Optional, TypeVar

from .. import agent_hosts, constants
from .xdg_homes import DEFAULTS, OWN_ENVIRONMENT_D, SYSTEM_ENVIRONMENT_D

Value = TypeVar("Value")
#: The most links followed on one path (the system's own limit is 32-40) and the most stamps one record holds.
MAX_LINKS, MAX_RECORDED = 40, 4096
#: What one stamp says (see :class:`Consulted`); None = not there.
Stamp = Optional[tuple[object, ...]]
#: The kinds of read a record holds: an entry looked up on a path, a folder's list of entries, a file's content.
ENTRY, LISTING, CONTENT = "entry", "listing", "content"


def _stamp(kind: str, path: str) -> Stamp:
    try:
        facts = os.lstat(path) if kind == ENTRY else os.stat(path)
        if kind == ENTRY:   # what a lookup of this name gives: which inode, of which type, a link's target
            return facts.st_dev, facts.st_ino, stat.S_IFMT(facts.st_mode), os.readlink(path) if stat.S_ISLNK(facts.st_mode) else ""
    except (OSError, ValueError):
        return None
    return facts.st_dev, facts.st_ino, facts.st_size, facts.st_mtime_ns, facts.st_ctime_ns


class Consulted:
    """What one reading read from the disk, each stamped BEFORE it is read: every ENTRY looked up on the way to a
    path (``lstat``: device, inode, type, a link's target — a rename, a replacement, a link pointed elsewhere or a
    mount changes it, and a missing entry recorded as missing stamps once it is made), every folder whose
    LISTING was read and every file whose CONTENT was read (``stat``: inode, size, modify and change times). An
    entry beside one on the path changes nothing (a busy ``/tmp``). Usage: :meth:`folder`, :meth:`listing`, :meth:`file`."""

    def __init__(self) -> None:
        self.stamps: dict[tuple[str, str], Stamp] = {}
        self.whole = True   # False once a path could not be followed to its end: the reading is never kept

    def _keep(self, kind: str, path: str) -> Stamp:
        key = (kind, path)
        if key not in self.stamps:
            if len(self.stamps) >= MAX_RECORDED:
                self.whole = False
                return None
            self.stamps[key] = _stamp(kind, path)
        return self.stamps[key]

    def folder(self, path: str) -> None:
        """Record every entry the system looks up to resolve absolute *path*, through every link."""
        self._follow(os.path.normpath(path), 0)

    def listing(self, path: str) -> None:
        """:meth:`folder` for *path*, and its list of entries: it is listed (a glob)."""
        self.folder(path)
        self._keep(LISTING, os.path.normpath(path))

    def file(self, path: str) -> None:
        """:meth:`folder` for *path*, and its content: it is read."""
        self.folder(path)
        self._keep(CONTENT, os.path.normpath(path))

    def _follow(self, path: str, links: int) -> None:
        if not path.startswith(os.sep):
            self.whole = False
            return
        current, parts = os.sep, [part for part in path.split(os.sep) if part]
        for at, part in enumerate(parts):
            step = os.path.join(current, part)
            found = self._keep(ENTRY, step)
            if found is None:
                return   # missing: the system looks no further
            if found[2] == stat.S_IFLNK:
                if links >= MAX_LINKS:
                    self.whole = False
                    return
                self._follow(os.path.normpath(os.path.join(current, str(found[3]), *parts[at + 1:])), links + 1)
                return
            if found[2] != stat.S_IFDIR:
                return   # a file: nothing below it
            current = step

    def unchanged(self) -> bool:
        """True while every recorded entry, listing and file stamps as it did."""
        return self.whole and all(_stamp(kind, path) == stamp for (kind, path), stamp in self.stamps.items())


class KeptReading(Generic[Value]):
    """One reading per key, worked out again only when its :class:`Consulted` record changed (one lock)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._kept: dict[Hashable, tuple[Value, Consulted]] = {}

    def get(self, key: Hashable, work_out: Callable[[Consulted], Value]) -> Value:
        with self._lock:
            kept = self._kept.get(key)
            if kept is not None and kept[1].unchanged():
                return kept[0]
            seen = Consulted()
            value = work_out(seen)
            if len(self._kept) >= MAX_KEYS:
                self._kept.clear()   # a home per test, or a changing environment: never grows without end
            self._kept[key] = (value, seen)
            return value


#: The most keys (homes, prefix lists, environments) kept at once.
MAX_KEYS = 16


#: macOS's automounted home map (``auto_home`` on ``/home``): a lookup of a name that is not there waits on
#: automountd (86 ms measured, every time), and nothing is there unless root changes the system's map. WHY
#: skipped: Linuxbrew's ``/home/linuxbrew`` prefix is looked up on every OS, which alone cost most of a reading.
AUTOMOUNTED = ("/home/", "/System/Volumes/Data/home/") if sys.platform == "darwin" else ()


def automounted(path: str) -> bool:
    """True for a path inside macOS's automounted home map (:data:`AUTOMOUNTED`): never looked up."""
    return any(os.path.normpath(path).startswith(folder) for folder in AUTOMOUNTED)


def hook_key(home: str, prefixes: tuple[str, ...]) -> tuple[Hashable, ...]:
    """What else the hooks' reading of *home* depends on: the homes and the variables that move them."""
    names = ("HOME", "USER", "LOGNAME", *(variable for _default, variable in DEFAULTS))
    return (home, prefixes, str(constants.hermes_root()), str(constants.hermes_home()),
            *(os.environ.get(name, "") for name in names), getattr(os, "getuid", lambda: 0)())


def record_hook_inputs(home: str, prefixes: tuple[str, ...], seen: Consulted) -> None:
    """Record, BEFORE the hooks' reading is worked out, every folder and file it reads beyond its places' own paths:
    each Homebrew prefix's marks, each agent's code folder (whose parent decides it), the Hermes profiles'
    plugin folders and environment.d's folders and files (which move ``$XDG_CONFIG_HOME`` / ``$XDG_DATA_HOME``).
    WHY each: :func:`..homebrew_folders`, :func:`..agent_code_folders`, ``hermes_plugins.folders`` and
    ``xdg_homes.moved`` look there, and a change there changes the places (a drift test holds the list)."""
    root = home.rstrip("/")
    for template in prefixes:
        prefix = template.replace("{home}", root)
        if ("{home}" not in template or home) and not automounted(prefix):
            seen.folder(os.path.join(prefix, "Homebrew"))
            seen.folder(os.path.join(prefix, "bin", "brew"))
    for host in agent_hosts.HOSTS:
        for folder in host.code_folders:
            seen.folder(os.path.join(root, folder))
    hermes = {str(constants.hermes_root()), str(constants.hermes_home())}
    for folder in sorted(hermes):
        seen.folder(os.path.join(folder, "plugins"))
        seen.listing(os.path.join(folder, "profiles"))
        for profile in sorted(glob.glob(os.path.join(glob.escape(folder), "profiles", "*"))):
            seen.folder(os.path.join(profile, "plugins"))
    own = os.path.normpath(os.path.expanduser("~"))
    for folder in (*SYSTEM_ENVIRONMENT_D, OWN_ENVIRONMENT_D.replace("{home}", own)):
        seen.listing(folder)
        for path in sorted(glob.glob(os.path.join(glob.escape(folder), "*.conf"))):
            seen.file(path)


def with_real_spellings(places: list[str] | tuple[str, ...], seen: Optional[Consulted] = None) -> tuple[str, ...]:
    """*places* and, beside each, the path the system resolves it to (``/etc/crontab`` is
    ``/private/etc/crontab`` on macOS): an agent may write either spelling. *seen* records the
    folders each place resolves through (before it is resolved)."""
    out = []
    for place in places:
        out.append(place)
        if "*" not in place:
            if seen is not None:
                seen.folder(place)
            out.append(os.path.realpath(place))
    return tuple(dict.fromkeys(out))


__all__ = ["AUTOMOUNTED", "CONTENT", "ENTRY", "LISTING", "MAX_KEYS", "MAX_LINKS", "MAX_RECORDED", "Consulted", "KeptReading", "automounted", "hook_key", "record_hook_inputs", "with_real_spellings"]
