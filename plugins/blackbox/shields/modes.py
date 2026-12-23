"""How the shields' registry reads one shield's mode (split from the package entry by the size alarm).

Usage (inside :mod:`shields` only)::

    mode = mode_of(shield)     # its ShieldMode; a mode that can not be read is marked ``unreadable``
"""

from __future__ import annotations

import logging

from .contract import Shield, ShieldMode

#: The package's own logger (the entry's name), so its lines read as before the split.
logger = logging.getLogger(__name__.rsplit(".", 1)[0])


def mode_of(shield: Shield) -> ShieldMode:
    """*shield*'s mode now (``shield.mode()``)."""
    try:
        return shield.mode()
    except Exception as exc:   # health: allow BLE001 -- moved as is: a mode that cannot be read is off (fails toward OFF)
        logger.warning("blackbox: shield %s mode could not be read: %s", shield.id, exc)
        return ShieldMode(enabled=False, unreadable=True)


__all__ = ["mode_of"]
