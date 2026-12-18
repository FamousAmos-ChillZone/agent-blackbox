"""One spelling of a path, whatever way an agent wrote it: the ONE canonicaliser the place checks share.

WHY (security finding, LOOP-002; Ivan's "other spellings of Hermes' config path"; CWE-41, CWE-22):
self-protection and the protected-place check compared paths as TEXT, so the same file written
another way passed in Block mode — ``/System/Volumes/Data`` + the home path (macOS' APFS data-volume
firmlink), a leading ``//``, a path relative to the working folder. One function answers for all of
them (LES-137), fed by the generic argument reader (``detection.action_parsing``).

Usage::

    absolute("../../.hermes/config.yaml", "/Users/me/camp/m72")   # "/Users/me/.hermes/config.yaml"
    absolute("/System/Volumes/Data/Users/me/.hermes/config.yaml")   # "/Users/me/.hermes/config.yaml"
    compared("/Users/me/Café")                                       # NFC, case-folded on macOS and Windows
    climbs("rm -rf ../build")                                        # True: read it from the call's folder
"""

from __future__ import annotations

import os
import re
import sys
import unicodedata

#: macOS' data volume, reached through a firmlink at "/": a path under it is the same file without it.
FIRMLINK = "/System/Volumes/Data"
#: Folders on these systems ignore case: ``~/.SSH/id_rsa`` is ``~/.ssh/id_rsa``.
FOLDS_CASE = sys.platform in ("darwin", "win32")
#: A path that climbs: ``..`` before a name (``../x``, ``./../x``, ``-f../x``), or ``..`` / ``../..`` as a whole
#: word. Never an ellipsis, nor a bare ``'..'`` handed to a function (``sys.path.insert(0, '..')``).
_CLIMBS = re.compile(r"(?<!\.)\.\.(?:/+(?!\.{1,2}/*(?:[\s;&|<>),]|$))[^\s;&|<>),]|(?:/+\.\.)*/*(?=[\s;&|<>]|$))")
#: Folders macOS mounts on demand (``/etc/auto_master``): only LOOKING at a name in one asks the directory service,
#: or a server on the network. No agent can put a file there.
ON_DEMAND = ("/home/", "/net/", "/Network/Servers/") if sys.platform == "darwin" else ()
_QUOTING = str.maketrans("", "", "'\"\\")


def absolute(path: str, cwd: str = "") -> str:
    """*path* as one absolute path: ``~`` and variables expanded, a relative one joined onto *cwd*,
    a leading ``//`` and the firmlink prefix folded, ``.`` and ``..`` resolved (normpath, no disk
    read); "" when it is relative and no *cwd* is given."""
    text = os.path.expanduser(os.path.expandvars(str(path or "").strip()))
    if not text:
        return ""
    if not os.path.isabs(text):
        if not cwd:
            return ""
        text = os.path.join(os.path.expanduser(str(cwd)), text)
    text = "/" + text.lstrip("/") if text.startswith("//") else text   # POSIX may keep a leading // apart; macOS and Linux do not
    if text == FIRMLINK or text.startswith(FIRMLINK + "/"):
        text = text[len(FIRMLINK):] or "/"
    return os.path.normpath(text)


def climbs(text: str) -> bool:
    """True when *text* (a command line, quoted or not) holds a path that climbs out of the folder it is
    read in (``rm -rf ../.claude``): what it names depends on that folder. A cheap test, no disk read."""
    return ".." in (bare := text.translate(_QUOTING)) and bool(_CLIMBS.search(bare))


def on_demand(path: str) -> bool:
    """True when looking *path* (absolute) up on disk would make macOS mount something: judge such a path by its
    text. ``cat /home/ubuntu/x`` (a server's path, named on a Mac) took 25 s of directory lookups on the hot path.
    Never the person's OWN home: where a company keeps homes there it is mounted already, and links in it must lead on."""
    text = absolute(path) if ON_DEMAND else ""
    return text.startswith(ON_DEMAND) and not (text + "/").startswith(absolute("~").rstrip("/") + "/")


def resolved(path: str) -> str:
    """Absolute *path* with the links of its EXISTING leading part resolved (``os.path.realpath``, not
    strict: the part that does not exist yet is kept as written): ``~/proj/h/config.yaml`` with
    ``~/proj/h`` → ``~/.hermes`` is ``~/.hermes/config.yaml``. WHY (review of 9da7156c96): a cloned repo or
    an unpacked archive can carry such a link, and a write through it reached Blackbox's settings.
    *path* itself when it is not absolute, or :func:`on_demand`. Bounded by the OS (a link loop ends ``realpath``)."""
    return os.path.realpath(path) if path and os.path.isabs(path) and not on_demand(path) else path


def compared(path: str) -> str:
    """*path* as two spellings of one file compare equal: Unicode NFC (macOS opens ``café`` with é
    or e + U+0301 as one file; FIX-0567), case-folded where folders ignore case."""
    normal = unicodedata.normalize("NFC", str(path))
    return normal.casefold() if FOLDS_CASE else normal


__all__ = ["FIRMLINK", "FOLDS_CASE", "absolute", "climbs", "compared", "on_demand", "resolved"]
