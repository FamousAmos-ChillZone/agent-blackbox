"""The shields screen's public records (engine SDK §18): a shield's card and its parts, and Network Shield's SSH access
and freeze views. Split from ``records.py`` (the size alarm), which re-exports them and keeps every record's order in
``MODELS`` (the spec and the generated clients list them in that order). Stdlib frozen dataclasses, as every record.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class ShieldRow:
    """One row of a shield's card: an icon and a state (``ok``, ``warn``, ``off`` …), its words, a second line, a logo
    (a path on this engine, "" when none)."""

    icon: str = ""
    state: str = ""
    text: str = ""
    sub: str = ""
    logo: str = ""


@dataclass(frozen=True)
class ShieldSection:
    """A titled group of rows on a shield's card ("Found on this machine", "Always watching")."""

    title: str = ""
    help: str = ""
    rows: tuple[ShieldRow, ...] = ()


@dataclass(frozen=True)
class ShieldOption:
    """One of a shield's chosen options and its values (a personal option — the person's own wallet addresses —
    never)."""

    name: str
    values: tuple[str, ...] = ()


@dataclass(frozen=True)
class ShieldStatus:
    """One shield: whether it is on, and whether Blackbox stops what it finds (block) or records it — and the card the
    person sees: its tagline, whether it is in beta, the identifier patterns of the findings it claims (its mark on a
    finding), its chosen options, what is wrong with its settings, and its card's sections."""

    id: str
    name: str = ""
    enabled: bool = False
    blocking: bool = False
    tagline: str = ""
    beta: bool = False
    claims: tuple[str, ...] = ()
    options: tuple[ShieldOption, ...] = ()
    problems: tuple[str, ...] = ()
    sections: tuple[ShieldSection, ...] = ()


@dataclass(frozen=True)
class SshAccessStatus:
    """SSH access as Network Shield sees it (read only in v1)."""

    enabled: bool = False
    sessions: int = 0
    keys_waiting: int = 0


@dataclass(frozen=True)
class FreezeStatus:
    """Whether this machine is frozen (read only: a client never freezes a machine)."""

    frozen: bool = False
    since: Optional[float] = None
    reason: str = ""


__all__ = ["FreezeStatus", "ShieldOption", "ShieldRow", "ShieldSection", "ShieldStatus", "SshAccessStatus"]
