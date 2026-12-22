"""The engine SDK's records, as the client receives them.

GENERATED from the engine's public records (``plugins/blackbox/engine/models``) by
``python -m plugins.blackbox.engine.contract``. Do not edit: change the records and regenerate.

Usage::

    verdict = Verdict.from_json(answer.body)
    verdict.decision, verdict.findings[0].severity, verdict.extra
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping, Optional

from ._record import _Record


@dataclass(frozen=True)
class Health(_Record):
    """The engine's coarse health, readable by any local program: on, degraded or off, what it serves and where its home is. ``proof`` answers a ``nonce`` (the client's check that it is the recorded engine)."""

    state: str = ""
    api: str = ''
    engine_version: str = ''
    home: str = ''
    instance_id: str = ''
    proof: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Finding(_Record):
    """One thing Blackbox found in an action: what kind, how severe, which rule tier, and what to do."""

    id: str = ""
    category: str = ""
    severity: str = ""
    title: str = ''
    tier: str = 'custom'
    confirmed: bool = False
    tool: str = ''
    kind: Optional[str] = None
    rule: str = ''
    advice: str = ''
    at: Optional[float] = None
    agent: str = ''
    project: str = ''
    matched: str = ''
    evidence: str = ''
    fields: Mapping[str, str] = field(default_factory=dict)
    key: str = ''
    blocking: bool = False
    rank: int = 0
    event: str = ''
    decision: str = ''
    found_in: str = ''
    session: str = ''
    folder: str = ''
    after_install: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Verdict(_Record):
    """Blackbox's judgement of one action. ``checked`` is False when the engine could not judge it (the client then applies its fail-open policy); ``ask_id`` names the question put to the person."""

    _NESTED: ClassVar[dict[str, type]] = {"findings": Finding}

    decision: str = ""
    checked: bool = True
    reason: str = ''
    message: str = ''
    findings: tuple[Finding, ...] = ()
    overridden: bool = False
    ask_id: Optional[str] = None
    doc_url: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CheckRequest(_Record):
    """An action to judge: the tool and its arguments as the agent would run it. ``args`` is the one free-form object in the contract, because every tool has its own arguments. ``agent`` is the label a developer's own agent gives itself (always ``custom:<name>``; the engine binds it to the calling program on first use and never lets it name a catalogue agent); ``session`` groups its actions in the trail."""

    tool: str = ""
    args: Mapping[str, object] = field(default_factory=dict)
    cwd: str = ''
    agent: Optional[str] = None
    session: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Ask(_Record):
    """An agent asked for a permission it does not have; the person answers it. ``detail`` is text the person must read before answering (empty for most)."""

    id: str = ""
    agent: str = ""
    capability: str = ""
    what: str = ''
    state: str = 'waiting'
    asked_at: float = 0.0
    detail: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AskRequest(_Record):
    """What an agent asks for: one capability, what it is for, and why."""

    capability: str = ""
    what: str = ''
    reason: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AskAnswer(_Record):
    """The person's answer to an ask: allow this once, allow always, or deny."""

    answer: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Approval(_Record):
    """A change held for the person's confirmation (a weakening change). It applies only once they say yes, and only as it was asked."""

    id: str = ""
    summary: str = ''
    state: str = 'waiting'
    expires_at: float = 0.0
    reasons: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ApprovalAnswer(_Record):
    """A companion app's signed answer to a held change (the proof is made with its paired key)."""

    approve: bool = False
    proof: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ApprovalChallenge(_Record):
    """``blackbox approve``'s one-time challenge for one held change: the person confirms it from their own terminal when root writes *nonce* into *folder* (the root-owned folder the engine checks)."""

    nonce: str = ""
    folder: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Permission(_Record):
    """One capability's setting for an agent (or every agent) and a project (or every project)."""

    capability: str = ""
    mode: str = ""
    agent: Optional[str] = None
    project: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PermissionChange(_Record):
    """Set one capability for some agents: tightening applies at once, loosening waits for the person."""

    capability: str = ""
    mode: str = ""
    agents: tuple[str, ...] = ()
    project: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Agent(_Record):
    """An agent on this machine: whether it is installed and whether Blackbox protects it."""

    id: str = ""
    name: str = ''
    installed: bool = False
    protected: bool = False
    custom: bool = False
    kind: str = ''
    folder: str = ''
    reason: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProtection(_Record):
    """Turn protection for one agent on or off (off waits for the person)."""

    on: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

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
class ProtectionState(_Record):
    """Whether the person stopped Blackbox (every agent's hooks then pass everything and record nothing) and since when (``blackbox stop`` / ``start``; the dashboard's Stop)."""

    stopped: bool = False
    since: Optional[float] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ProtectionChange(_Record):
    """Stop protection (``true``: waits for the person) or turn it back on (``false``: at once)."""

    stopped: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ListingAccepted(_Record):
    """The person accepted that verified threat records the DKG node listed before are gone: how many were accepted, and how many the node still lists (those stay checked)."""

    accepted: int = 0
    still_listed: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ThreatStatus(_Record):
    """The local copy of the threat graph: how current it is and how many rules it holds."""

    state: str = ""
    verified_rules: int = 0
    community_rules: int = 0
    last_sync: Optional[float] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ThreatMatch(_Record):
    """What the threat graph says about one value (a domain, an address, a package)."""

    value: str = ""
    found: bool = False
    tier: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    title: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationPolicy(_Record):
    """What reaches the person as notifications — the engine's notification policy's own switches: all of them (``enabled``), security notices (on by default; turning them off waits for the person), an agent starting and ending (``lifecycle``) and a periodic summary (``digest``). Per-agent mutes and quiet hours stay on the dashboard's notification page."""

    enabled: bool = True
    security: bool = True
    lifecycle: bool = False
    digest: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Settings(_Record):
    """The protection settings a client may read and set (sharing consent is not one: DEC-275)."""

    _NESTED: ClassVar[dict[str, type]] = {"notifications": NotificationPolicy}

    mode: str = ""
    block_severity: str = 'critical'
    notifications: NotificationPolicy = field(default_factory=NotificationPolicy)
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SettingsChange(_Record):
    """The settings to change; a field left out stays as it is. Lowering protection waits for the person."""

    _NESTED: ClassVar[dict[str, type]] = {"notifications": NotificationPolicy}

    mode: Optional[str] = None
    block_severity: Optional[str] = None
    notifications: Optional[NotificationPolicy] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Event(_Record):
    """One thing that happened, in order. ``cursor`` resumes after it; ``ref`` names what it is about (a finding, an ask, an approval, a shield). A ``gap`` event says events from ``gap_from`` to ``gap_to`` can no longer be read — never a silent skip (LES-226)."""

    cursor: str = ""
    kind: str = ""
    at: float = 0.0
    ref: str = ''
    summary: str = ''
    gap_from: Optional[str] = None
    gap_to: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Job(_Record):
    """A long call (a sync, a rescan) running in the engine; ask it again by ``id`` until it is done."""

    id: str = ""
    kind: str = ''
    state: str = 'running'
    started_at: float = 0.0
    finished_at: Optional[float] = None
    error_code: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class HookAnswer(_Record):
    """The engine's answer to one agent hook event (the hook runner's ``hooks.event``): ``decision`` is ``block`` for an action stopped (``message`` says why, for the agent), ``flag`` or ``allow`` otherwise (empty when the event decides nothing); ``note`` is what an agent is told after a tool ran; ``recorded`` whether the event was recorded as that agent's (only an event from its own hook runner is: DEC-144)."""

    decision: str = ''
    message: str = ''
    note: str = ''
    recorded: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ErrorBody(_Record):
    """Why a request failed: a stable ``code``, words for people, a help page and the request's id."""

    code: str = ""
    message: str = ''
    doc_url: str = ''
    request_id: str = ''
    retryable: bool = False
    details: Mapping[str, str] = field(default_factory=dict)
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentInstance(_Record):
    """One agent session (``kind`` "session") or a sub-agent it started ("sub-agent", its session in ``parent``). ``status`` is live, waiting (for its person: ``waiting_for`` says for what) or ended (``ended``, ``end_reason``). ``protection`` is how it runs: in the OS sandbox, only its shells sandboxed, or with Blackbox's hooks only, said in words in ``protection_label``. The counts are its tool calls Blackbox judged, stopped, flagged, and decided to stop too late (they ran). ``root_note`` says when a program it started runs as root."""

    id: str = ""
    agent: str = ""
    kind: str = ""
    status: str = ""
    started: float = 0.0
    last: float = 0.0
    ended: Optional[float] = None
    end_reason: str = ''
    parent: str = ''
    sub_agents: tuple[str, ...] = ()
    project: str = ''
    task: str = ''
    model: str = ''
    launch: str = ''
    protection: str = 'hooks'
    protection_label: str = ''
    waiting_for: str = ''
    checked: int = 0
    refused: int = 0
    flagged: int = 0
    too_late: int = 0
    last_action: str = ''
    root_note: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentCoverage(_Record):
    """One coding agent kind (``agent``, its ``name``): whether Blackbox's hooks are in its config (``state``, said in ``detail``), its last hook event and how many it sent, and how many of its processes run now with no Blackbox session (``unprotected_runs``)."""

    agent: str = ""
    name: str = ''
    state: str = ''
    detail: str = ''
    last_event: Optional[float] = None
    events: int = 0
    unprotected_runs: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["Agent", "AgentCoverage", "AgentInstance", "AgentProtection", "Approval", "ApprovalAnswer", "ApprovalChallenge", "Ask", "AskAnswer", "AskRequest", "CheckRequest", "ErrorBody", "Event", "Finding", "FreezeStatus", "Health", "HookAnswer", "Job", "ListingAccepted", "NotificationPolicy", "Permission", "PermissionChange", "ProtectionChange", "ProtectionState", "Settings", "SettingsChange", "ShieldOption", "ShieldRow", "ShieldSection", "ShieldStatus", "SshAccessStatus", "ThreatMatch", "ThreatStatus", "Verdict"]
