"""System and app settings of security relevance an agent can change, refused in every macOS agent sandbox
(DOM-007 N11). Entry of the ``settings`` sub-package.

- :mod:`.backup`: excluding the person's files from Time Machine (N11.6).

Usage::

    from .settings import settings_lines
    settings_lines()   # rendered with the never-list
"""

from __future__ import annotations

from .backup import BACKUP_EXCLUSION, backup_lines


def settings_lines() -> list[str]:
    """Every settings refusal here."""
    return backup_lines()


__all__ = ["BACKUP_EXCLUSION", "backup_lines", "settings_lines"]
