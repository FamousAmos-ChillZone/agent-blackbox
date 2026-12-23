"""How the shields' registry reads one shield's mode (split from the package entry by the size alarm), and what a
shield enforces when its saved settings can not be read.

Usage (inside :mod:`shields` only)::

    mode = mode_of(shield)     # its ShieldMode; a mode that can not be read is marked ``unreadable``
    mode = guarded("network-shield", lambda: from_entry(shield_entry()))   # each shield's own ``current()``

A mode that can not be read (its section is there but corrupt: ``setting_lists.UnreadableSection``, or the read
raised) is NEVER "off": the shield keeps enforcing the last mode it read well in this process, or, with none, its
protective default — on, with no optional choice (its built-in protection runs). The mode is marked ``unreadable``,
so every change to it waits for the person (``approvals.weakening``), and each failure is recorded ONCE as a HIGH
finding until the shield reads well again (LES-159: unknown takes the protective branch; LES-166: what is in force
is said, never a saved flag).
"""

from __future__ import annotations

import dataclasses
import logging
import threading
from typing import Callable

from .contract import Shield, ShieldMode

#: The package's own logger (the entry's name), so its lines read as before the split.
logger = logging.getLogger(__name__.rsplit(".", 1)[0])


#: The last mode each shield read well in this process, and the shields whose read fails now (one HIGH finding per
#: failure, not one per read: a hook call reads every shield's mode).
_LAST_GOOD: dict[str, ShieldMode] = {}
_FAILING: set[str] = set()
_LOCK = threading.Lock()
#: What a shield enforces with no good read yet: on, with no optional choice.
PROTECTIVE_DEFAULT = ShieldMode(enabled=True, unreadable=True)


def mode_of(shield: Shield) -> ShieldMode:
    """*shield*'s mode now (``shield.mode()``); one that can not be read keeps protecting (module doc)."""
    return guarded(shield.id, shield.mode)


def guarded(shield_id: str, read: Callable[[], ShieldMode]) -> ShieldMode:
    """*read()*, the shield's mode from its saved settings; when it raises (a corrupt section raises
    ``setting_lists.UnreadableSection``), the mode the shield keeps enforcing instead (module doc). Each shield's
    ``mode.current()`` reads through this, so every caller — the hooks' snapshot, the sandbox, the enforcer — sees
    the same protective answer, never "off"."""
    try:
        mode = read()
    except Exception as exc:   # health: allow BLE001 -- any failure to read is "could not tell", never "off"
        return _unreadable(shield_id, exc)
    if mode.unreadable:   # already the kept mode of an inner guard (mode_of over a shield's own current())
        return mode
    with _LOCK:
        _LAST_GOOD[shield_id] = mode
        _FAILING.discard(shield_id)
    return mode


def _unreadable(shield_id: str, exc: Exception) -> ShieldMode:
    with _LOCK:
        last = _LAST_GOOD.get(shield_id)
        first = shield_id not in _FAILING
        _FAILING.add(shield_id)
    kept = dataclasses.replace(last, unreadable=True) if last is not None else PROTECTIVE_DEFAULT
    if first:
        logger.error("blackbox: shield %s settings could not be read (%s); it keeps protecting with %s",
                     shield_id, type(exc).__name__, "its last good settings" if last else "its protective default")
        _record(shield_id, "its last good settings" if last else "its protective default (on, no optional choice)")
    return kept


def _record(shield_id: str, kept: str) -> None:
    """The HIGH finding of one shield's settings that can not be read (best effort: a hook's path is fail-open)."""
    from .. import audit
    finding = {"identifier": "blackbox-shield-settings-unreadable", "category": "self-protection", "severity": "high",
               "title": f"{shield_id}'s saved settings could not be read; it keeps protecting with {kept}",
               "tool_name": "blackbox-settings", "confirmed": True, "source": "custom"}
    try:
        audit.record(event="shields.settings_unreadable", findings=[finding], detail={"shield": shield_id, "kept": kept})
    except Exception:   # health: allow BLE001 -- the error line above stays; the protection itself is not affected
        logger.warning("blackbox: the unreadable-settings finding for %s was not recorded", shield_id, exc_info=True)


__all__ = ["PROTECTIVE_DEFAULT", "guarded", "mode_of"]
