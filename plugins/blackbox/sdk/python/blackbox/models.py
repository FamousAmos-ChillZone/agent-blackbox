"""The engine SDK's records, as the client receives them.

GENERATED from the engine's public records (``plugins/blackbox/engine/models``) by
``python -m plugins.blackbox.engine.contract``. Do not edit: change the records and regenerate.

Usage::

    verdict = Verdict.from_json(answer.body)
    verdict.decision, verdict.findings[0].severity, verdict.extra
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from ._models.agent import (
    Agent, AgentAction, AgentAttachCoverage, AgentCoverage, AgentFacet,
    AgentHistoryFacets, AgentHooksChanged, AgentHookSession, AgentInstance,
    AgentInstructionFile, AgentMcpServer, AgentProblem, AgentProcess, AgentProfile,
    AgentProfileDetail, AgentProtectAll, AgentProtection, AgentScopeSettings,
    AgentUnprotectedRun, AttachedAgent, ConnectedAgent,
)
from ._models.agent_map import (
    AgentMap, AgentMapCoverage, AgentMapEntry, AgentMapEvent, AgentMapInstalled,
    AgentMapLaunch, AgentMapProfiles, AgentMapScope, AgentMapSource, AgentMapTerm,
)
from ._models.conversation import (
    ConversationTurn, KeptPrompt, PromptTextState, WatchSuggestion,
)
from ._models.exposure import (
    ExposedListener, ExposureView, PostureCheck, PostureFix, PostureFixes,
    PostureRefreshRequested, PostureView, ProgramSignature, StartupItem,
    TamperGuardChange, TamperGuardState, TamperStatus,
)
from ._models.file import (
    FileChange, FileRefusal, OpenInSandbox, ProtectedItem, ProtectRequest, SandboxAgent,
    SandboxApp, SandboxLaunch, SandboxLayer, SandboxOpened, SandboxStatus,
)
from ._models.network import (
    AddressBlock, AddressUnblock, AutoBlock, BlockedAddress, BlockedName, BruteForce,
    EnforcerStatus, FailedLogin, Freeze, GraphState, ListSizeAcceptance, NetworkAlert,
    NetworkOverview, PublicList, RemoteAccess, RemoteAlert, RemoteLock, RemoteProcess,
    RemoteService, RemoteSession, RemoteSettingsChange, RemoteTool, RemoteWho,
    SessionEnd, SessionEndRequested, SshKeyApproval, SshKeyChoice, SshKeyRemoval,
    SshKeyRemovalRequested, SshSettingsChange, Unfreeze,
)
from ._models.notification import (
    DeliveredCursor, DeliveredMark, LeaseRequest, Notice, NotificationDelivery,
    NotificationFeed, NotificationLease, NotificationPolicy, NotificationPolicyChange,
    NotificationTest, NotifierState,
)
from ._models.permission import (
    AgentStop, AskHeldBack, CataloguePermission, FolderClear, FolderRule, FolderSet,
    NamedRule, OpenPlace, OpenPlaceChange, PermissionCatalogue, PermissionClear,
    PermissionRule, RestartNeeded, ScopeAgent, UnreadRule,
)
from ._models.shield import (
    FreezeStatus, ShieldEvent, ShieldEventFact, ShieldEventSession, ShieldEventStep,
    ShieldOption, ShieldRow, ShieldSection, ShieldStatus, SshAccessStatus, SshApproval,
    SshControl, SshKey, SshLogin, SshNote, SshOrganisation, SshUnreadable,
)
from ._models.shield_settings import (
    ShieldSettingField, ShieldSettingOption, ShieldSettingsChange, ShieldSettingsForm,
    ShieldSettingUnread, ShieldSettingValues,
)
from ._models.threat import ThreatRule
from ._models.traffic import (
    AppConnection, AppTraffic, Battery, DiskUse, MemoryUse, NetworkInterface,
    NetworkTraffic, SystemStatus,
)
from ._record import _Record


@dataclass(frozen=True)
class Health(_Record):
    """The engine's coarse health, readable by any local program: on, degraded or off, what it serves and where its home is. ``proof`` answers a ``nonce`` (the client's check that it is the recorded engine)."""

    state: Literal["on", "degraded", "off"] | str = ""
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
    severity: Literal["info", "low", "medium", "high", "critical"] | str = ""
    title: str = ''
    tier: Literal["verified", "community", "heuristic", "custom", "local"] | str = 'custom'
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
    occurrence: str = ''
    source: Literal["public", "community", "heuristic", "custom", "llm", "secret", "engine", "helper", ""] | str = 'heuristic'
    host_agent: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Verdict(_Record):
    """Blackbox's judgement of one action. ``checked`` is False when the engine could not judge it (the client then applies its fail-open policy); ``ask_id`` names the question put to the person."""

    _NESTED: ClassVar[dict[str, type]] = {"findings": Finding}

    decision: Literal["allow", "flag", "ask", "block"] | str = ""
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
    """An action to judge: the tool and its arguments as the agent would run it. ``args`` is the one free-form object in the contract, because every tool has its own arguments. ``agent`` is the label a developer's own agent gives itself (always ``custom:<name>``; the engine binds it to the calling program on first use and never lets it name a catalogue agent)."""

    tool: str = ""
    args: Mapping[str, object] = field(default_factory=dict)
    cwd: str = ''
    agent: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AskChoice(_Record):
    """One answer a person is offered for an ask, in the words every client shows: ``once``, ``agent`` (this agent type), ``all`` (every agent) or ``deny``."""

    choice: Literal["once", "agent", "all", "deny"] | str = ""
    label: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Ask(_Record):
    """An agent asked for a permission it does not have; the person answers it. ``detail`` is text the person must read before answering (empty for most). ``answers`` are the ones to offer, ``default`` the one to suggest, and ``project_choice`` the project a lasting allow (``agent``, ``all``) may be kept to ("" when none). The OWNER's alone ("" for an agent reading or opening its own ask): the permission's ``name`` and what allowing it can ``cost``, the asker's product name (``agent_name``), the ``project`` it asked in and File Shield's sentence for the person (``text``: "Codex in ~/shop wants to use Docker.", the host or item asked for quoted and capped)."""

    _NESTED: ClassVar[dict[str, type]] = {"answers": AskChoice}

    id: str = ""
    agent: str = ""
    capability: str = ""
    what: str = ''
    state: Literal["waiting", "allowed", "denied", "expired"] | str = 'waiting'
    asked_at: float = 0.0
    detail: str = ''
    answers: tuple[AskChoice, ...] = ()
    default: str = ''
    project_choice: str = ''
    name: str = ''
    cost: str = ''
    agent_name: str = ''
    project: str = ''
    text: str = ''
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
    """The person's answer to an ask: allow this ``once``, for this ``agent`` type, for ``all`` agents, ``always`` (this agent in this project: an older client's answer), or ``deny``. ``project``: keep an ``agent`` or ``all`` allow to the ask's project (``Ask.project_choice``). Every allow waits for the person; deny applies at once."""

    answer: Literal["once", "agent", "all", "always", "deny"] | str = ""
    project: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Approval(_Record):
    """A change held for the person's confirmation (a weakening change). It applies only once they say yes, and only as it was asked."""

    id: str = ""
    summary: str = ''
    state: Literal["waiting", "approved", "denied", "expired"] | str = 'waiting'
    expires_at: float = 0.0
    reasons: tuple[str, ...] = ()
    route: str = ''
    body_sha256: str = ''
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
    mode: Literal["allow", "ask", "block"] | str = ""
    agent: Optional[str] = None
    project: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PermissionChange(_Record):
    """Set one capability for some agents: tightening applies at once, loosening waits for the person. ``ports`` (``local-ports`` only, 1-65535, at most 32): the localhost ports still reachable while it is blocked; a port added is a loosening."""

    capability: str = ""
    mode: Literal["allow", "ask", "block"] | str = ""
    agents: tuple[str, ...] = ()
    project: Optional[str] = None
    ports: tuple[int, ...] = ()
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

    state: Literal["synced", "syncing", "behind", "unavailable", "unknown"] | str = ""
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
class Settings(_Record):
    """The protection settings a client may read and set (sharing consent is not one: only the person gives it, never a client)."""

    _NESTED: ClassVar[dict[str, type]] = {"notifications": NotificationPolicy}

    mode: Literal["audit", "block"] | str = ""
    block_severity: Literal["info", "low", "medium", "high", "critical"] | str = 'critical'
    notifications: NotificationPolicy = field(default_factory=NotificationPolicy)
    conversation_text: Literal["off", "this-dashboard", "on"] | str = 'off'
    conversation_text_until: Optional[float] = None
    auto_attach: Optional[bool] = None
    record_prompt_text: bool = False
    history_days: int = 30
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SettingsChange(_Record):
    """The settings to change; a field left out stays as it is. Lowering protection waits for the person."""

    _NESTED: ClassVar[dict[str, type]] = {"notifications": NotificationPolicyChange}

    mode: Optional[str] = None
    block_severity: Optional[str] = None
    notifications: Optional[NotificationPolicyChange] = None
    conversation_text: Optional[str] = None
    auto_attach: Optional[bool] = None
    record_prompt_text: Optional[bool] = None
    history_days: Optional[int] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Event(_Record):
    """One thing that happened, in order. ``cursor`` resumes after it; ``ref`` names what it is about (a finding, an ask, an approval, a shield). A ``gap`` event says events from ``gap_from`` to ``gap_to`` can no longer be read — never a silent skip."""

    cursor: str = ""
    kind: Literal["finding", "verdict.blocked", "ask.waiting", "ask.answered", "approval.waiting", "approval.done", "shield.changed", "protection.changed", "health.changed", "gap"] | str = ""
    at: float = 0.0
    ref: str = ''
    summary: str = ''
    gap_from: Optional[str] = None
    gap_to: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Job(_Record):
    """A long call (a sync, a rescan) running in the engine; ask it again by ``id`` until it is done. *progress*: how far it is, 0 to 1 (None while it can not tell); *message*: what it is doing now, in words ("" none)."""

    id: str = ""
    kind: str = ''
    state: Literal["running", "done", "failed"] | str = 'running'
    started_at: float = 0.0
    finished_at: Optional[float] = None
    error_code: Optional[str] = None
    progress: Optional[float] = None
    message: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class HookAnswer(_Record):
    """The engine's answer to one agent hook event (the hook runner's ``hooks.event``): ``decision`` is ``block`` for an action stopped (``message`` says why, for the agent), ``flag`` or ``allow`` otherwise (empty when the event decides nothing); ``note`` is what an agent is told after a tool ran; ``recorded`` whether the event was recorded as that agent's (only an event from its own hook runner is)."""

    decision: str = ''
    message: str = ''
    note: str = ''
    recorded: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ErrorBody(_Record):
    """Why a request failed: a stable ``code``, words for people, a help page and the request's id. ``param``: the request field refused, for ``invalid_request`` ("scope.folder", "rules[2]"; "" when no one field is)."""

    code: Literal["engine_unavailable", "engine_identity_unproven", "engine_too_old", "not_authorized", "scope_refused", "agent_cannot_change", "read_only_view", "caller_unverified", "agent_not_trusted", "approval_denied", "approval_expired", "not_found", "invalid_request", "query_limit", "too_large", "rate_limited", "graph_unavailable", "internal", "conversation_text_off", "idempotency_key_reused"] | str = ""
    message: str = ''
    doc_url: str = ''
    request_id: str = ''
    retryable: bool = False
    details: Mapping[str, str] = field(default_factory=dict)
    param: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FindingConversation(_Record):
    """One finding occurrence. ``conversation``, ``tool_input`` and ``tool_result`` (what the tool answered) are filled only when asked for (``include=conversation``) and allowed; ``included`` says which it was, and ``truncated`` that the kept text was cut short when it was recorded."""

    _NESTED: ClassVar[dict[str, type]] = {"finding": Finding, "conversation": ConversationTurn}

    finding: Finding = field(default_factory=Finding)
    included: bool = False
    conversation: tuple[ConversationTurn, ...] = ()
    tool_input: str = ''
    tool_result: str = ''
    truncated: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AddressBlock", "AddressUnblock", "Agent", "AgentAction", "AgentAttachCoverage", "AgentCoverage", "AgentFacet", "AgentHistoryFacets", "AgentHookSession", "AgentHooksChanged", "AgentInstance", "AgentInstructionFile", "AgentMap", "AgentMapCoverage", "AgentMapEntry", "AgentMapEvent", "AgentMapInstalled", "AgentMapLaunch", "AgentMapProfiles", "AgentMapScope", "AgentMapSource", "AgentMapTerm", "AgentMcpServer", "AgentProblem", "AgentProcess", "AgentProfile", "AgentProfileDetail", "AgentProtectAll", "AgentProtection", "AgentScopeSettings", "AgentStop", "AgentUnprotectedRun", "AppConnection", "AppTraffic", "Approval", "ApprovalAnswer", "ApprovalChallenge", "Ask", "AskAnswer", "AskChoice", "AskHeldBack", "AskRequest", "AttachedAgent", "AutoBlock", "Battery", "BlockedAddress", "BlockedName", "BruteForce", "CataloguePermission", "CheckRequest", "ConnectedAgent", "ConversationTurn", "DeliveredCursor", "DeliveredMark", "DiskUse", "EnforcerStatus", "ErrorBody", "Event", "ExposedListener", "ExposureView", "FailedLogin", "FileChange", "FileRefusal", "Finding", "FindingConversation", "FolderClear", "FolderRule", "FolderSet", "Freeze", "FreezeStatus", "GraphState", "Health", "HookAnswer", "Job", "KeptPrompt", "LeaseRequest", "ListSizeAcceptance", "ListingAccepted", "MemoryUse", "NamedRule", "NetworkAlert", "NetworkInterface", "NetworkOverview", "NetworkTraffic", "Notice", "NotificationDelivery", "NotificationFeed", "NotificationLease", "NotificationPolicy", "NotificationPolicyChange", "NotificationTest", "NotifierState", "OpenInSandbox", "OpenPlace", "OpenPlaceChange", "Permission", "PermissionCatalogue", "PermissionChange", "PermissionClear", "PermissionRule", "PostureCheck", "PostureFix", "PostureFixes", "PostureRefreshRequested", "PostureView", "ProgramSignature", "PromptTextState", "ProtectRequest", "ProtectedItem", "ProtectionChange", "ProtectionState", "PublicList", "RemoteAccess", "RemoteAlert", "RemoteLock", "RemoteProcess", "RemoteService", "RemoteSession", "RemoteSettingsChange", "RemoteTool", "RemoteWho", "RestartNeeded", "SandboxAgent", "SandboxApp", "SandboxLaunch", "SandboxLayer", "SandboxOpened", "SandboxStatus", "ScopeAgent", "SessionEnd", "SessionEndRequested", "Settings", "SettingsChange", "ShieldEvent", "ShieldEventFact", "ShieldEventSession", "ShieldEventStep", "ShieldOption", "ShieldRow", "ShieldSection", "ShieldSettingField", "ShieldSettingOption", "ShieldSettingUnread", "ShieldSettingValues", "ShieldSettingsChange", "ShieldSettingsForm", "ShieldStatus", "SshAccessStatus", "SshApproval", "SshControl", "SshKey", "SshKeyApproval", "SshKeyChoice", "SshKeyRemoval", "SshKeyRemovalRequested", "SshLogin", "SshNote", "SshOrganisation", "SshSettingsChange", "SshUnreadable", "StartupItem", "SystemStatus", "TamperGuardChange", "TamperGuardState", "TamperStatus", "ThreatMatch", "ThreatRule", "ThreatStatus", "Unfreeze", "UnreadRule", "Verdict", "WatchSuggestion"]
