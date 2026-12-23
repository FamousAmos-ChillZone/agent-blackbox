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
    page: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKey(_Record):
    """One key that can log in to this machine: whose authorized-keys file it is in, its comment and type, its SHA256 fingerprint, whether it is approved, and whether it is a certificate authority (approved by its public key)."""

    user: str = ""
    fingerprint: str = ""
    key_type: str = ''
    comment: str = ''
    approved: bool = False
    cert_authority: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshLogin(_Record):
    """One SSH session now: ``in`` to this machine or ``out`` from it, the remote address, the user, the program, how it logged in, and whether its key is approved (None when it can not be told)."""

    direction: str = 'in'
    remote_ip: str = ''
    user: str = ''
    program: str = ''
    method: str = ''
    approved: Optional[bool] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshUnreadable(_Record):
    """One stored approval that is not in force (it can not be read): how it is shown, why, and its stored ``text`` — what a removal names."""

    shown: str = ""
    why: str = ''
    text: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshNote(_Record):
    """One recent SSH access event: when, what (one line), and its kind."""

    at: float = 0.0
    text: str = ''
    kind: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshControl(_Record):
    """Whether the system protection helper enforces SSH access here: ``supported`` on this system, its ``error`` ("" none), whether the setting is ``in_effect`` (None until the helper says), and ``fresh``: the helper reported lately."""

    supported: bool = False
    error: str = ''
    in_effect: Optional[bool] = None
    fresh: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshOrganisation(_Record):
    """The organisation that manages this machine's SSH access, and the level it sets (None: it sets none)."""

    name: str = ""
    level: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FreezeStatus(_Record):
    """Whether this machine is frozen, since when and why; at which ``level`` (``trusted``: only approved keys and the organisation's addresses), by which ``organisation`` ("" the person's own), and whether it is ``in_effect`` now. The owner freezes at the trusted level (``shields.network.freeze_machine``) and lifts a freeze (``shields.network.unfreeze``)."""

    frozen: bool = False
    since: Optional[float] = None
    reason: str = ''
    level: str = ''
    organisation: str = ''
    in_effect: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshAccessStatus(_Record):
    """SSH access as Network Shield sees it. *enabled*: the helper reports SSH control in effect now; *sessions*: live sessions into this machine; *keys_waiting*: keys that can log in and are not approved. The Network Shield page's whole view: the stored and effective level and every level there is, the organisation that manages it, why the level would lock everyone out (``refused``, "" when it would not), the helper's control, the keys that can log in (``keys_complete`` False with ``keys_reason`` when they could not all be read), the fingerprints the person approved here (``own_approvals``), stored approvals not in force, the sessions now, recent events and the freeze."""

    _NESTED: ClassVar[dict[str, type]] = {"organisation": SshOrganisation, "control": SshControl, "keys": SshKey, "unreadable": SshUnreadable, "logins": SshLogin, "recent": SshNote, "freeze": FreezeStatus}

    enabled: bool = False
    sessions: int = 0
    keys_waiting: int = 0
    level: str = ''
    effective_level: str = ''
    levels: tuple[str, ...] = ()
    organisation: Optional[SshOrganisation] = None
    refused: str = ''
    control: SshControl = field(default_factory=SshControl)
    keys_complete: bool = True
    keys_reason: str = ''
    keys: tuple[SshKey, ...] = ()
    own_approvals: tuple[str, ...] = ()
    unreadable: tuple[SshUnreadable, ...] = ()
    logins: tuple[SshLogin, ...] = ()
    recent: tuple[SshNote, ...] = ()
    freeze: Optional[FreezeStatus] = None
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
    """One event of a shield's local report (the shields screen's events): what happened, what to do, its facts and the session's steps. ``story`` is HTML-safe text with a few bold spans. A LIST never serves the person's request: ``asked`` is always "", and ``story`` is "" for an event whose story would hold the request (Trader Shield's, until its prose is built without it). ``event_id``: the event's one id (``shields.event_id``: derived from the event, never its place); the one-event read takes it. ``sandbox``: a Playground test, read from the sandbox's own logs (the old page's ``"sandbox": true``, its SANDBOX tag) — only to the owner while sandbox mode is on (the list, and the one-event read by the id the list gave); never a real event."""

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
    sandbox: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["FreezeStatus", "ShieldEvent", "ShieldEventFact", "ShieldEventSession", "ShieldEventStep", "ShieldOption", "ShieldRow", "ShieldSection", "ShieldStatus", "SshAccessStatus", "SshControl", "SshKey", "SshLogin", "SshNote", "SshOrganisation", "SshUnreadable"]
