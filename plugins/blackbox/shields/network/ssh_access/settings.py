"""The person's own SSH access setting: the level and their approved entries, in Network Shield's
section (``shields.network-shield.ssh_level`` / ``ssh_approved``).

Read entry by entry (LES-PENDING-72c44c): a bad stored entry is dropped alone and named in
``problems``, every good one stays. Written strictly (one bad entry refuses the whole save, and
nothing is stored), and only through :func:`save_settings` — the general settings route refuses
these keys (``mode.validate``), so lowering the level or approving a key always goes through the
SSH access endpoint, which asks the person first (``api``).

**Lockout guard:** strict or maximum with no approved entry at all (the person's and the
organisation's together) is refused at write time with why — sshd would let nobody in. The root
helper refuses the same plan again on its side.

Usage::

    now = settings()                  # SshSettings(level="flag", entries=(), problems=())
    save_settings("strict", (entry,)) # raises SettingsRefused with the sentence
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional

from .. import mode as mode_module
from .keys import entry_json, read_entry
from .model import CONTROLLED_LEVELS, DEFAULT_LEVEL, LEVELS, ApprovedEntry

#: Most entries the person may approve.
MAX_LOCAL_ENTRIES = 200
LOCKOUT = ("SSH access can not be strict or maximum with no approved key or certificate authority: "
           "nobody could log in. Approve at least one first.")


class SettingsRefused(ValueError):
    """A save refused, with the sentence to show (nothing was stored)."""


@dataclass(frozen=True)
class SshSettings:
    """The stored setting: *level*, the person's *entries* (origin ``local``) and *problems*, one
    sentence per stored entry that could not be read and is ignored."""

    level: str
    entries: tuple[ApprovedEntry, ...]
    problems: tuple[str, ...]


def read_settings(section: Mapping[str, Any]) -> SshSettings:
    """The setting as *section* (Network Shield's stored config section) holds it."""
    problems: list[str] = []
    level = section.get(mode_module.OPT_SSH_LEVEL, DEFAULT_LEVEL)
    if level not in LEVELS:
        problems.append(f"shields.{mode_module.SHIELD_ID}.ssh_level is not valid; {DEFAULT_LEVEL} is used")
        level = DEFAULT_LEVEL
    raw = section.get(mode_module.OPT_SSH_APPROVED, [])
    if not isinstance(raw, list):
        return SshSettings(level, (), (*problems, f"shields.{mode_module.SHIELD_ID}.ssh_approved is not a list and is ignored"))
    entries: dict[str, ApprovedEntry] = {}
    for index, item in enumerate(raw):
        entry = read_entry(item, origin="local")
        if entry is None:
            problems.append(f"shields.{mode_module.SHIELD_ID}.ssh_approved[{index}] is not valid and is ignored")
        elif len(entries) < MAX_LOCAL_ENTRIES:
            entries.setdefault(entry.fingerprint, entry)
    return SshSettings(level, tuple(entries.values()), tuple(problems))


def settings() -> SshSettings:
    """The setting in force now, read from the config like every other setting."""
    return read_settings(mode_module.stored_section())


def _strict_entries(raw: Iterable[ApprovedEntry | Mapping[str, Any]]) -> tuple[ApprovedEntry, ...]:
    entries: dict[str, ApprovedEntry] = {}
    for index, item in enumerate(raw):
        entry = read_entry(entry_json(item) if isinstance(item, ApprovedEntry) else item, origin="local")
        if entry is None:
            raise SettingsRefused(f"approved entry {index + 1} is not valid (a key needs its SHA256 fingerprint or its "
                                  "public key; an authority needs its public key; users, sources and label must be valid)")
        entries.setdefault(entry.fingerprint, entry)
    if len(entries) > MAX_LOCAL_ENTRIES:
        raise SettingsRefused(f"at most {MAX_LOCAL_ENTRIES} approved entries")
    return tuple(entries.values())


def lockout_reason(level: str, approved: Iterable[ApprovedEntry], now: Optional[float] = None) -> Optional[str]:
    """Why *level* with *approved* would lock everyone out (None when it would not): a controlled
    level with no entry that is still valid."""
    now = time.time() if now is None else now
    alive = [entry for entry in approved if not entry.expires_at or entry.expires_at > now]
    return LOCKOUT if level in CONTROLLED_LEVELS and not alive else None


def save_settings(level: str, local_entries: Iterable[ApprovedEntry | Mapping[str, Any]]) -> SshSettings:
    """Stores *level* and the person's *local_entries* (each checked strictly), after the lockout
    guard: the entries that would count (the organisation's too, :func:`..effective`) must hold
    one valid entry at a controlled level. Raises :class:`SettingsRefused` (nothing stored)."""
    if level not in LEVELS:
        raise SettingsRefused(f"the level must be one of: {', '.join(LEVELS)}")
    entries = _strict_entries(local_entries)
    from .organisation import effective_for   # lazy: organisation reads this module's settings()
    effective = effective_for(SshSettings(level, entries, ()))
    reason = lockout_reason(effective.level, effective.approved)
    if reason:
        raise SettingsRefused(reason)
    section = mode_module.complete_section({mode_module.OPT_SSH_LEVEL: level,
                                            mode_module.OPT_SSH_APPROVED: [entry_json(entry) for entry in entries]})
    from ....kernel.settings import write_settings
    result = write_settings({"shields": {mode_module.SHIELD_ID: section}},
                            validators=(lambda _payload: (mode_module.SHIELD_ID, section, []),))
    if not result.get("ok"):
        raise SettingsRefused("; ".join(result.get("errors") or ["the setting could not be saved"]))
    return settings()
