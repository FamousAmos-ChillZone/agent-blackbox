"""No file is excluded from Time Machine from inside the agent sandbox (DOM-007 N11.6; LOOP-007 cycle 9).

The agent attack: ``tmutil addexclusion <path>`` needs no administrator. It marks the item with the extended
attribute :data:`BACKUP_EXCLUSION` and Time Machine stops backing it up, silently. An agent that excludes
``~/Documents``, a project or ``~/Library/Keychains`` (the way back the keychain watch points the person to)
prepares a loss nobody can undo. The path-wide exclusions (``tmutil addexclusion -p``), ``disable`` and
deleting snapshots need root, which the sandbox never has.

The refusal is on the attribute (``file-write-xattr`` filtered by its name), so it holds for ``tmutil``,
``xattr -w`` and any library call alike. Measured on macOS 27.2.1 (2026-12-14), 3 runs each: both refused
inside, the exclusion lands outside.

What it costs: build tools that mark their own caches excluded (cargo marks ``target/``) carry on (cargo
build 3/3) but their caches are backed up. WHY not exempt build folders by name: renaming a person's folder
to ``target``, excluding it and renaming it back keeps the attribute.

Usage::

    backup_lines()   # rendered with the never-list
"""

from __future__ import annotations

from ..sbpl import quote, tagged

KIND = "backup-exclusion"
#: The attribute Time Machine's per-item exclusion is kept in (what ``tmutil addexclusion`` writes).
BACKUP_EXCLUSION = "com.apple.metadata:com_apple_backup_excludeItem"


def backup_lines() -> list[str]:
    """Writing (or removing) :data:`BACKUP_EXCLUSION` on any file refused."""
    return tagged([f"(deny file-write-xattr (xattr {quote(BACKUP_EXCLUSION)}))"], KIND)


__all__ = ["BACKUP_EXCLUSION", "KIND", "backup_lines"]
