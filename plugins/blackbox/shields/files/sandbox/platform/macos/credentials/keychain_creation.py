"""No NEW keychain is made in the person's keychains folder from inside the agent sandbox (DOM-007 N8.2; Mira's
live round M4 on a SIP-on VM: ``security create-keychain`` still made a keychain file inside 3/3 after the
search-list refusal, :mod:`.keychain_settings`, landed).

The agent attack: a keychain whose password the agent chose, made beside the person's own, is half of
re-plumbing their keychain (the other half, the search list, is closed already).

Measured on macOS 27.2.1 (2026-12-14, in a temporary home): saving into an EXISTING keychain is a write by
the saving process itself (git's keychain helper, gh, ``security add-generic-password``): it writes a
temporary ``.fl…`` file and renames it ONTO the keychain, and Seatbelt counts that rename as creating the
keychain's name. So a refusal of every ``*.keychain`` / ``*.keychain-db`` name made would also stop the
person's tools saving a password. The rule refuses creating such a name EXCEPT the keychains that exist
when the profile is rendered (and the login keychain by name), as ONE deny with ``require-not``: no allow
line, so it never re-opens a keychain the ``keychain`` permission closes (LES-262).

What an agent loses: making a new keychain in ``~/Library/Keychains``. A keychain the person adds later is
saved into from inside after the next profile render.

Usage::

    keychain_creation_lines(home)   # rendered with the never-list
"""

from __future__ import annotations

import os
import re

from ..sbpl import quote, tagged

KIND = "keychain-creation"
#: The person's keychains folder, home-relative.
KEYCHAINS = "Library/Keychains"
#: Kept even when the folder can not be read: Apple's default keychain.
LOGIN = ("login.keychain-db", "login.keychain")
#: The most existing keychains named (a person has a handful).
MAX_KEYCHAINS = 64
_NAME = re.compile(r".+\.keychain(-db)?")


def existing_keychains(home: str) -> tuple[str, ...]:
    """The keychain files directly in *home*'s keychains folder now, and the login keychain's names."""
    folder = os.path.join(home.rstrip("/"), KEYCHAINS)
    try:
        found = sorted(name for name in os.listdir(folder) if _NAME.fullmatch(name))[:MAX_KEYCHAINS]
    except OSError:
        found = []
    return tuple(os.path.join(folder, name) for name in dict.fromkeys([*LOGIN, *found]))


def keychain_creation_lines(home: str) -> list[str]:
    """Creating any keychain name under *home*'s keychains folder refused, but the existing ones."""
    folder = os.path.join(home.rstrip("/"), KEYCHAINS)
    kept = " ".join(f"(require-not (literal {quote(path)}))" for path in existing_keychains(home))
    pattern = re.escape(folder).replace('"', '\\"') + r"/.+\.keychain(-db)?$"
    return tagged([f'(deny file-write-create (require-all (regex #"^{pattern}") {kept}))'], KIND)


__all__ = ["KEYCHAINS", "KIND", "LOGIN", "MAX_KEYCHAINS", "existing_keychains", "keychain_creation_lines"]
