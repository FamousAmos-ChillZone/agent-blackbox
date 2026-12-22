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

@dataclass(frozen=True)
class ShieldEventFact(_Record):
    """One labelled fact of a shield event; ``mono``: shown in a fixed-width font."""

    label: str = ""
    value: str = ''
    mono: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldEventStep(_Record):
    """One step of the session around a shield event (a model call, a tool call, a file read …): the agent's own action, never the person's words; ``this``: the step the event is about."""

    type: str = ""
    at: float = 0.0
    tool: str = ''
    label: str = ''
    result: str = ''
    threats: tuple[str, ...] = ()
    threat_titles: tuple[str, ...] = ()
    this: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldEventSession(_Record):
    """The agent session a shield event happened in."""

    id: str = ''
    agent: str = ''
    model: str = ''
    start: str = ''
    end: str = ''
    status: str = ''
    steps: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldEvent(_Record):
    """One event of a shield's local report (the shields screen's events, design §18): what happened, what to do, its facts and the session's steps. ``story`` is HTML-safe text with a few bold spans. In a LIST the person's request is never served (DEC-290, Leah's R5): ``asked`` is always "", and ``story`` is "" for an event whose story would hold the request (Trader Shield's, until its prose is built without it). ``event_id``: the event's one id (``shields.event_id``: derived from the event, never its place); the one-event read takes it."""

    _NESTED: ClassVar[dict[str, type]] = {"session": ShieldEventSession, "facts": ShieldEventFact, "timeline": ShieldEventStep}

    at: float = 0.0
    identifier: str = ""
    title: str = ''
    severity: str = ''
    outcome: str = ''
    tool: str = ''
    command: str = ''
    asked: str = ''
    logo: str = ''
    story: str = ''
    session: ShieldEventSession = field(default_factory=ShieldEventSession)
    what_to_do: tuple[str, ...] = ()
    facts: tuple[ShieldEventFact, ...] = ()
    timeline: tuple[ShieldEventStep, ...] = ()
    event_id: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["FreezeStatus", "ShieldEvent", "ShieldEventFact", "ShieldEventSession", "ShieldEventStep", "ShieldOption", "ShieldRow", "ShieldSection", "ShieldStatus", "SshAccessStatus"]
