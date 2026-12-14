"""Browsers' credential stores closed to an agent's reads AND writes in the macOS sandbox (BB-075, Mira's live
round M4 on a SIP-on VM: Chrome's Cookies and Login Data were READ inside the sandbox 3/3 on land 7d5311fe78).

Why they were readable: only the hooks read ``kernel.protected_defaults.BROWSER_CREDENTIAL_STORES``; no
sandbox did (the list's own note: "the agent sandboxes do NOT close them yet"). A read the hooks can not
see (a path computed while the command runs, ``sqlite3 "$(…)"``) reached them. Now the profile reads the
SAME list (LES-137).

The globs mean what they mean to the hooks (``fnmatch``: ``*`` crosses ``/``), so ``<root>/*/Cookies`` covers
``Default/Cookies``, ``Profile 1/Cookies`` and Chrome 96+'s ``Default/Network/Cookies``; Seatbelt's own glob
helper (``*`` within one part) would have missed the last. Each entry becomes one regex, ``*`` as ``.*``.

What an agent loses: nothing it needs: an automation browser keeps its own profile elsewhere, and a site's
session is the person's, not the agent's.

Usage::

    browser_store_lines(home)   # rendered with the never-list
"""

from __future__ import annotations

import re

from .......kernel.protected_defaults import BROWSER_CREDENTIAL_STORES
from ..sbpl import tagged

KIND = "browser-credentials"


def store_regex(glob: str) -> str:
    """One kernel glob as a Seatbelt regex body: ``*`` any characters, ``/`` included (as ``fnmatch``)."""
    return "^" + ".*".join(re.escape(part).replace('"', '\\"') for part in glob.split("*")) + "$"


def browser_store_lines(home: str) -> list[str]:
    """Every credential store refused to reads and writes, ``~`` as *home*."""
    home = home.rstrip("/")
    globs = [home + glob[1:] if glob.startswith("~/") else glob for glob in BROWSER_CREDENTIAL_STORES]
    regexes = " ".join(f'(regex #"{store_regex(glob)}")' for glob in globs)
    return tagged([f"(deny file-read* file-write* {regexes})"], KIND)


__all__ = ["KIND", "browser_store_lines", "store_regex"]
