"""The engine SDK's shield screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/shield_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class ShieldRow(_Record):
    """One row of a shield's card: an icon and a state (``ok``, ``warn``, ``off`` …), its words, a second line, a logo (a path on this engine, "" when none)."""

    icon: str = ''
    state: str = ''
    text: str = ''
    sub: str = ''
    logo: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSection(_Record):
    """A titled group of rows on a shield's card ("Found on this machine", "Always watching")."""

    _NESTED: ClassVar[dict[str, type]] = {"rows": ShieldRow}

    title: str = ''
    help: str = ''
    rows: tuple[ShieldRow, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldOption(_Record):
    """One of a shield's chosen options and its values (a personal option — the person's own wallet addresses — never)."""

    name: str = ""
    values: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldStatus(_Record):
    """One shield: whether it is on, and whether Blackbox stops what it finds (block) or records it — and the card the person sees: its tagline, whether it is in beta, the identifier patterns of the findings it claims (its mark on a finding), its chosen options, what is wrong with its settings, and its card's sections."""

    _NESTED: ClassVar[dict[str, type]] = {"options": ShieldOption, "sections": ShieldSection}

    id: str = ""
    name: str = ''
    enabled: bool = False
    blocking: bool = False
    tagline: str = ''
    beta: bool = False
    claims: tuple[str, ...] = ()
    options: tuple[ShieldOption, ...] = ()
    problems: tuple[str, ...] = ()
    sections: tuple[ShieldSection, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshAccessStatus(_Record):
    """SSH access as Network Shield sees it (read only in v1)."""

    enabled: bool = False
    sessions: int = 0
    keys_waiting: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FreezeStatus(_Record):
    """Whether this machine is frozen (read only: a client never freezes a machine)."""

    frozen: bool = False
    since: Optional[float] = None
    reason: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["FreezeStatus", "ShieldOption", "ShieldRow", "ShieldSection", "ShieldStatus", "SshAccessStatus"]
