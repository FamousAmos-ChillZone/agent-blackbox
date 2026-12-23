"""A self-signed app trusted by its OWN certificate, pinned when the person first confirmed it (DEC-317).

A companion app the person builds and signs themselves chains to no Apple root, so no Team ID can name it. What
can: its signing certificate. At the first pairing the person confirms, the app's identity is read and kept —
its bundle identifier and its leaf certificate's SHA-256 (and SHA-1, the hash a code requirement names). Every
later connection is held to that identity: the running program's signature is intact, its identifier is the
pinned one and its leaf certificate is the pinned one. Any other certificate is a new identity, never the
same app.

Usage::

    pin = pin_of("/Applications/Companion.app/Contents/MacOS/Companion")   # PinnedApp, or None
    holds("/Applications/Companion.app/Contents/MacOS/Companion", pin)    # True / False / None (could not check)

``None`` is never trust: a tool that failed or timed out, or a system without ``codesign``, could not tell. WHY
both hashes: the requirement names the SHA-1 (codesign's own form), and the SHA-256 is compared too, so a SHA-1
collision alone never passes.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from . import platform

Runner = Callable[[list[str]], Optional[tuple[int, str]]]
#: Whether this system can hold an app to its certificate at all (macOS: ``codesign``); elsewhere nothing is pinned.
SUPPORTED = platform.PINS_CERTIFICATES
#: A bundle identifier this check names in a requirement: letters, digits, dots and dashes only, so nothing
#: else can be written into the requirement's text.
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,254}")
#: The largest certificate read (a leaf certificate is a few KiB).
MAX_CERTIFICATE_BYTES = 64 * 1024


@dataclass(frozen=True)
class PinnedApp:
    """The identity a confirmed app is held to: its bundle identifier and its leaf certificate's hashes (hex)."""

    identifier: str
    leaf_sha256: str
    leaf_sha1: str

    def requirement(self) -> str:
        """The code requirement a running program must satisfy to be this app."""
        return f'identifier "{self.identifier}" and certificate leaf = H"{self.leaf_sha1}"'


def pin_of(path: str, run: Optional[Runner] = None) -> Optional[PinnedApp]:
    """The identity of the program at *path* as it is signed now, or None when it is not intact, names no
    identifier this check accepts, or could not be read. *path* may be a process id in digits: codesign then judges
    that process's RUNNING code, not the file it started from."""
    run = run or platform.run
    intact = run(platform.intact_command(path))
    if intact is None or intact[0] != 0:
        return None
    identifier = _identifier(run(platform.display_command(path)))
    leaf = _leaf(path, run)
    if identifier is None or leaf is None:
        return None
    return PinnedApp(identifier, hashlib.sha256(leaf).hexdigest(), hashlib.sha1(leaf).hexdigest())


def holds(path: str, pin: PinnedApp, run: Optional[Runner] = None) -> Optional[bool]:
    """Whether the program at *path* (or a process id in digits, its running code) is the pinned app: True, False,
    or None when it could not be checked."""
    run = run or platform.run
    intact = run(platform.intact_command(path))
    if intact is None:
        return None
    if intact[0] != 0 or not IDENTIFIER.fullmatch(pin.identifier):
        return False
    meets = run(platform.requirement_command(path, pin.requirement()))
    if meets is None:
        return None
    if meets[0] != 0:
        return False
    leaf = _leaf(path, run)
    if leaf is None:
        return None
    return hashlib.sha256(leaf).hexdigest() == pin.leaf_sha256


def _identifier(shown: Optional[tuple[int, str]]) -> Optional[str]:
    if shown is None or shown[0] != 0:
        return None
    found = re.search(r"^Identifier=(\S+)$", shown[1], re.MULTILINE)
    return found.group(1) if found and IDENTIFIER.fullmatch(found.group(1)) else None


def _leaf(path: str, run: Runner) -> Optional[bytes]:
    """The leaf certificate (DER) *path* is signed with, written into a private folder and read back once."""
    with tempfile.TemporaryDirectory(prefix="blackbox-certs-") as folder:   # 0700: only this user reads it
        prefix = str(Path(folder) / "certificate")
        done = run(platform.extract_command(path, prefix))
        if done is None or done[0] != 0:
            return None
        leaf = Path(prefix + "0")
        try:
            if not leaf.is_file() or leaf.stat().st_size > MAX_CERTIFICATE_BYTES:
                return None
            return leaf.read_bytes()
        except OSError:
            return None


__all__ = ["IDENTIFIER", "MAX_CERTIFICATE_BYTES", "SUPPORTED", "PinnedApp", "holds", "pin_of"]
