"""OpenSSH's files in a person's home that an agent may read and never change: the login files, the settings, every file
the settings ``Include``, and the public keys.

WHY the included files: ssh reads them as it reads ``~/.ssh/config``, and a setting in any of them can name a command ssh
runs the next time the person connects. So the place list follows the person's own ``Include`` lines, wherever they point,
beside the usual names (:data:`FOLDERS`, :data:`FILES`), which are closed before anything includes them. WHY the public
keys: the person copies a ``.pub`` file to a server to let its key in.

Usage::

    found = included("/Users/me")          # SshPlaces(folders=("/Users/me/.ssh/config.d",), files=(…), globs=(…))
    included(home, seen)                   # the same; *seen* (real_places.Consulted) records each file and folder read
    holders("/Users/me")                   # the folders above them, which must not be swapped for another

An ``Include`` of ``folder/*`` closes the folder; of any other wildcard, the files that match now and the pattern itself.
"""

from __future__ import annotations

import glob
import logging
import os
import re
from dataclasses import dataclass
from typing import Optional

from ..bounded_files import read_small_text
from .real_places import Consulted

logger = logging.getLogger(__name__)

SETTINGS = "{home}/.ssh/config"
#: What OpenSSH runs or trusts at a login into this machine, and the settings ssh reads.
LOGIN_FILES = ("{home}/.ssh/rc", "{home}/.ssh/environment", "{home}/.ssh/authorized_keys", "{home}/.ssh/authorized_keys2", SETTINGS)
#: The usual folder of included settings, and the files OrbStack and Colima (Lima) write for the person's settings to include.
FOLDERS = ("{home}/.ssh/config.d",)
FILES = ("{home}/.orbstack/ssh/config", "{home}/.colima/ssh_config")
#: Every public key in the person's ``~/.ssh``.
PUBLIC_KEYS = "{home}/.ssh/*.pub"
#: The most text read of one settings file, files read in all, and paths kept of one pattern (ssh itself nests 16 deep).
MAX_BYTES, MAX_FILES, MAX_MATCHES = 1024 * 1024, 64, 200

_INCLUDE = re.compile(r"^\s*include(?:\s*=|\s)(.*)$", re.IGNORECASE)
_WORD = re.compile(r'"([^"]*)"|(\S+)')
_VARIABLE = re.compile(r"\$\{(\w+)\}")
_WILD = re.compile(r"[*?\[]")


@dataclass(frozen=True)
class SshPlaces:
    """Absolute paths: whole ``folders``, single ``files`` (there or not) and ``globs`` (``*`` and ``?`` only)."""

    folders: tuple[str, ...] = ()
    files: tuple[str, ...] = ()
    globs: tuple[str, ...] = ()


def include_patterns(text: str, home: str) -> list[str]:
    """The absolute patterns the ``Include`` lines of *text* name, as ssh reads them: quotes, ``~``, ``%d`` and
    ``${NAME}`` resolved, a relative one from ``~/.ssh``. The ONE reader of ``Include`` (``kernel.remote_hosts`` asks it too)."""
    found = []
    for line in text.splitlines():
        include = _INCLUDE.match(line)
        for quoted, bare in _WORD.findall(include.group(1)) if include else ():
            if bare.startswith("#"):
                break
            name = _VARIABLE.sub(lambda variable: os.environ.get(variable.group(1), ""), quoted or bare).replace("%d", home)
            if name == "~" or name.startswith("~/"):
                name = home + name[1:]
            name = os.path.expanduser(name)   # another account's home (``~name/…``)
            if name and not name.startswith("~"):
                found.append(os.path.normpath(os.path.join(home, ".ssh", name)))
    return found


def included(home: str, seen: Optional[Consulted] = None) -> SshPlaces:
    """What the settings of the person at *home* include now, followed through the included files too, and the public keys
    there now (each by name as well: one may be a link, and the file it leads to is closed with it)."""
    root = home.rstrip("/")
    seen = Consulted() if seen is None else seen
    folders: list[str] = []
    files = seen.glob(PUBLIC_KEYS.replace("{home}", glob.escape(root)), MAX_MATCHES)
    globs: list[str] = []
    waiting, read = [SETTINGS.replace("{home}", root)], set()
    waiting += seen.glob(glob.escape(FOLDERS[0].replace("{home}", root)) + "/*", MAX_MATCHES)
    files += waiting[1:]
    while waiting:
        path = waiting.pop(0)
        if path in read:
            continue
        if len(read) >= MAX_FILES:
            logger.warning("blackbox: more than %d ssh settings files; what the rest include is not closed to agents", MAX_FILES)
            break
        read.add(path)
        seen.file(path)
        text = read_small_text(path, MAX_BYTES)
        if text is None:
            if os.path.isfile(path):
                logger.warning("blackbox: an ssh settings file could not be read; what it includes is not closed to agents")
            continue
        for pattern in include_patterns(text, root):
            matches = [pattern]
            if _WILD.search(pattern):
                matches = seen.glob(pattern, MAX_MATCHES)
                folder, last = os.path.split(pattern)
                whole = last == "*" and not _WILD.search(folder) and not (root + "/.ssh/").startswith(folder.rstrip("/") + "/")
                (folders if whole else globs).append(folder if whole else re.sub(r"\[[^\[\]/]*\]", "?", pattern))
            files += matches
            waiting += matches
    return SshPlaces(*(tuple(dict.fromkeys(paths)) for paths in (folders, files, globs)))


def holders(home: str) -> list[str]:
    """The folders of *home* that hold a settings file ssh reads, up to the home itself. WHY: a folder moved away and another
    put in its place changes the file without writing it. A missing one counts only when the person's settings include it:
    otherwise a tool that makes its own folder (``~/.colima``) could not."""
    root, places = home.rstrip("/"), included(home)
    named = [*places.folders, *places.files, *places.globs]
    usual = [place.replace("{home}", root) for place in (*FOLDERS, *FILES)]
    out = []
    for place in named + [path for path in usual if os.path.isdir(os.path.dirname(path))]:
        parent = os.path.dirname(place)
        while parent.startswith(root + "/"):
            if not _WILD.search(parent):
                out.append(parent)
            parent = os.path.dirname(parent)
    return list(dict.fromkeys(out))


__all__ = ["FILES", "FOLDERS", "LOGIN_FILES", "PUBLIC_KEYS", "SETTINGS", "SshPlaces", "holders", "include_patterns", "included"]
