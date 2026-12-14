"""No file is excluded from Time Machine from inside the agent sandbox (DOM-007 N11.6; LOOP-007 cycle 9).

The agent attack: ``tmutil addexclusion <path>`` needs no administrator. It marks the item with the extended
attribute :data:`BACKUP_EXCLUSION` and Time Machine stops backing it up, silently. An agent that excludes
``~/Documents``, a project or ``~/Library/Keychains`` (the way back the keychain watch points the person to)
prepares a loss nobody can undo. The path-wide exclusions (``tmutil addexclusion -p``), ``disable`` and
deleting snapshots need root, which the sandbox never has.

The refusal is on the attribute (``file-write-xattr`` filtered by its name), so it holds for ``tmutil``,
``xattr -w`` and any library call alike. Measured on macOS 27.2.1 (2026-12-14), 3 runs each: both refused
inside, the exclusion lands outside.

A CLONE carries the attribute with no attribute write (Theo's review of ecc358f3c4: ``cp -c`` of an excluded
file, the person's content written into the clone and renamed over their file, left it excluded with its
content whole). So clones are refused too (``file-clone``); every copy tool measured falls back to copying.

What it costs: build tools that mark their own caches excluded (cargo marks ``target/``) carry on (cargo
build 3/3) but their caches are backed up; with clones refused, an explicit ``cp -c`` and Node's
``COPYFILE_FICLONE_FORCE`` fail, while plain ``cp``, ``ditto``, ``shutil.copy2``, ``npm install``, ``swift build``
and Node's ``COPYFILE_FICLONE`` fall back to copying (measured 2026-12-14; pnpm's clone import, bun's
clonefile backend and Xcode on Mira's VM). WHY not exempt build folders by name: renaming a person's folder
to ``target``, excluding it and renaming it back keeps the attribute.

Residual (stated): an item that is ALREADY excluded (a ``target/`` the person's own cargo marked outside the
sandbox) can be reused: the person's content written into it, or their files moved into it, and renamed into
place. No profile rule tells that rename from any other; the helper's watch of newly excluded items in the
person's folders is the layer that sees it.

Usage::

    backup_lines()   # rendered with the never-list
"""

from __future__ import annotations

from ..sbpl import quote, tagged

KIND = "backup-exclusion"
#: The attribute Time Machine's per-item exclusion is kept in (what ``tmutil addexclusion`` writes).
BACKUP_EXCLUSION = "com.apple.metadata:com_apple_backup_excludeItem"


def backup_lines() -> list[str]:
    """Writing (or removing) :data:`BACKUP_EXCLUSION` on any file refused, and cloning any file (a clone keeps it)."""
    return tagged([f"(deny file-write-xattr (xattr {quote(BACKUP_EXCLUSION)}))", "(deny file-clone)"], KIND)


__all__ = ["BACKUP_EXCLUSION", "KIND", "backup_lines"]
