"""The keychain refused to a sandboxed agent while the ``keychain`` permission is blocked (moved from
``profile.py`` unchanged; rendered with the permission lines there).

Usage::

    keychain_lines("/Users/me")   # the Security server's lookup, ~/Library/Keychains and every folder above it kept
"""

from __future__ import annotations

from pathlib import Path

from ..sbpl import quote as _quote, tagged

#: The keychain, while the ``keychain`` permission is blocked: the daemon every file-keychain call
#: goes through, and the person's keychain files (so they can not be copied out to be cracked
#: offline). Probed on macOS 27.2 (LOOP-001 cycle 10): with the daemon refused, a ``security``
#: lookup fails ("parameters not valid") instead of searching, and git's keychain helper fails
#: (-50); the folder's listing is refused (EPERM), 3 of 3. The data-protection keychain needs an
#: entitlement no command-line tool has, so it is closed to agents already.
KEYCHAIN_SERVICES = ("com.apple.SecurityServer",)
KEYCHAIN_FOLDER = "~/Library/Keychains"


def keychain_lines(home: str) -> list[str]:
    """The keychain refused (:data:`KEYCHAIN_SERVICES`, :data:`KEYCHAIN_FOLDER` under *home*), and every
    folder from its parent up to *home* kept in place. WHY: the rule names the path, so renaming
    ``~/Library`` walked the files out from under it (LOOP-001 cycle 34). The private stores' closed
    folders happened to pin ``~/Library`` too, but the keychain must not depend on that."""
    folder = KEYCHAIN_FOLDER.replace("~", home, 1)
    above = [str(level) for level in Path(folder).parents if str(level).startswith(home)]
    return tagged(["(deny mach-lookup " + " ".join(f'(global-name "{name}")' for name in KEYCHAIN_SERVICES) + ")",
                   f"(deny file-read* file-write* (subpath {_quote(folder)}))",
                   "(deny file-write-unlink " + " ".join(f"(literal {_quote(level)})" for level in above) + ")"], "keychain")


__all__ = ["KEYCHAIN_FOLDER", "KEYCHAIN_SERVICES", "keychain_lines"]
