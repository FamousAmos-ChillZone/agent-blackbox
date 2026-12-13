"""The hook runner's record: which interpreters run every agent's hooks, their binaries' hashes, and the
install folders that must not change under them.

The hook launcher (``agent_hooks._python``) runs the runner only with base interpreters it recorded in
``judge-here.json`` in Blackbox's home (a self-protection place), and the dashboard believes a hook
event only from one of them (``agent_hooks.observe.sender``). WHY the folders and the hash (review of
FIX-0935, HIGH): such an interpreter usually lives in a folder the PERSON owns
(``~/.hermes/tools/python-3.14…``, a Homebrew Cellar); an agent that edits its ``encodings/__init__.py``,
a ``lib/`` file, a ``pyvenv.cfg`` or the binary itself is believed under ``-I -S`` all the same. So
each recorded interpreter's install folder (the one above its ``bin``), when the person owns it, joins
the places every layer keeps unchanged (``detection.paths.guard_places.install_root_places``: refused by
the hooks, read-only in the sandbox), and the binary's SHA-256 is recorded and checked.

What this does not close (LES-238): a library injected into the real interpreter at start
(``LD_PRELOAD``, ``DYLD_INSERT_LIBRARIES``), and a change made by a program that is neither an agent's
tool call nor inside the sandbox — the hash then fails the event closed (answered, not believed).

Usage::

    interpreters()            # ("/…/python-3.14.7…/bin/python3.14",)
    install_folders()         # ("/…/python-3.14.7…",) — only folders the person owns
    hashes(paths)             # {path: sha256} for the record
    matches(path, recorded)   # the binary is still the one recorded (a stat-keyed cache)
"""

from __future__ import annotations

import hashlib
import os
from functools import lru_cache

from .. import constants
from ..bounded_files import read_json_object

#: Where the record lives, in Blackbox's home, and its keys (``agent_hooks.protect.judge_here`` spells
#: them too, standard library only: a test holds them equal).
FILE = ("agent-hooks", "judge-here.json")
INTERPRETERS_KEY, HASHES_KEY = "interpreters", "interpreter_hashes"
#: The most bytes hashed of one binary (a standalone Python is tens of MB; nothing bigger is one).
MAX_HASH_BYTES = 256 * 1024 * 1024


def _record() -> dict:
    return read_json_object(constants.blackbox_home().joinpath(*FILE)) or {}


def interpreters() -> tuple[str, ...]:
    """The base interpreters the launcher was written with (absolute paths; () before the first write)."""
    listed = _record().get(INTERPRETERS_KEY)
    return tuple(str(item) for item in listed if isinstance(item, str) and os.path.isabs(item)) if isinstance(listed, list) else ()


def recorded_hashes() -> dict[str, str]:
    listed = _record().get(HASHES_KEY)
    return {str(path): str(digest) for path, digest in listed.items() if isinstance(digest, str)} if isinstance(listed, dict) else {}


def install_folder(interpreter: str) -> str:
    """The folder *interpreter* is installed in (the one above its ``bin``), when the person owns it;
    "" otherwise (a system interpreter: changing it needs root, and its prefix is ``/usr``)."""
    parent = os.path.dirname(interpreter)
    folder = os.path.dirname(parent) if os.path.basename(parent) == "bin" else parent
    try:
        return folder if folder not in ("", os.sep) and os.stat(folder).st_uid == os.getuid() else ""   # windows-footgun: ok (POSIX owner)
    except (OSError, AttributeError):
        return ""


def install_folders() -> tuple[str, ...]:
    return tuple(dict.fromkeys(folder for folder in map(install_folder, interpreters()) if folder))


def _digest(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
            if handle.tell() > MAX_HASH_BYTES:
                return ""
    return digest.hexdigest()


@lru_cache(maxsize=16)
def _cached_digest(path: str, _identity: tuple) -> str:
    return _digest(path)


def digest(path: str) -> str:
    """*path*'s SHA-256 ("" when it can not be read), cached on what a change can not keep: the inode,
    size and change time (``ctime``: no program can set it back) — the hot path hashes once."""
    try:
        status = os.stat(path)
    except OSError:
        return ""
    return _cached_digest(path, (status.st_ino, status.st_size, status.st_ctime_ns, status.st_mtime_ns))


def hashes(paths) -> dict[str, str]:
    return {path: digest(path) for path in paths}


def matches(path: str, recorded: dict[str, str]) -> bool:
    """*path*'s binary is the one recorded (False when no hash was recorded for it: fail closed)."""
    want = recorded.get(path, "")
    return bool(want) and digest(path) == want


__all__ = ["FILE", "HASHES_KEY", "INTERPRETERS_KEY", "digest", "hashes", "install_folder", "install_folders", "interpreters",
           "matches", "recorded_hashes"]
