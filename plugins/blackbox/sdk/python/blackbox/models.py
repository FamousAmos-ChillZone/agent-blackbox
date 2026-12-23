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

from ._models.addition import AdditionChange, ShieldAddition, ShieldAdditionInfo
from ._models.agent import (
    Agent, AgentAction, AgentAttachCoverage, AgentCoverage, AgentFacet,
    AgentHistoryFacets, AgentHooksChanged, AgentHookSession, AgentInstance,
    AgentInstructionFile, AgentMcpServer, AgentProblem, AgentProcess, AgentProfile,
    AgentProfileDetail, AgentProtectAll, AgentProtection, AgentScopeSettings,
    AgentUnprotectedRun, AttachedAgent, ConnectedAgent, ExportedInstance,
)
from ._models.agent_map import (
    AgentMap, AgentMapCoverage, AgentMapEntry, AgentMapEvent, AgentMapInstalled,
    AgentMapLaunch, AgentMapProfiles, AgentMapScope, AgentMapSource, AgentMapTerm,
)
from ._models.conversation import (
    ConversationTurn, KeptPrompt, PromptTextState, WatchSuggestion,
)
from ._models.file import (
    FileChange, FileRefusal, OpenInSandbox, ProtectedItem, ProtectRequest, SandboxAgent,
    SandboxApp, SandboxLaunch, SandboxLayer, SandboxOpened, SandboxStatus,
)
from ._models.local_graph import LocalEvent, LocalGraph, LocalSession, LocalThreat
from ._models.network.exposure import (
    ExposedListener, ExposureView, PostureCheck, PostureFix, PostureFixes,
    PostureRefreshRequested, PostureView, ProgramSignature, StartupItem,
    TamperGuardChange, TamperGuardState, TamperStatus,
)
from ._models.network.network import (
    AddressBlock, AddressUnblock, AutoBlock, BlockedAddress, BlockedName, BruteForce,
    EnforcerStatus, FailedLogin, Freeze, GraphState, ListSizeAcceptance, NetworkAlert,
    NetworkOverview, PublicList, RemoteAccess, RemoteAlert, RemoteLock, RemoteProcess,
    RemoteService, RemoteSession, RemoteSettingsChange, RemoteTool, RemoteWho,
    SessionEnd, SessionEndRequested, SshKeyApproval, SshKeyChoice, SshKeyRemoval,
    SshKeyRemovalRequested, SshSettingsChange, Unfreeze,
)
from ._models.network.traffic import (
    AppConnection, AppTraffic, Battery, DiskUse, MemoryUse, NetworkInterface,
    NetworkTraffic, SystemStatus,
)
from ._models.notification import (
    DeliveredCursor, DeliveredMark, LeaseRequest, Notice, NotificationDelivery,
    NotificationFeed, NotificationLease, NotificationPolicy, NotificationPolicyChange,
    NotificationTest, NotifierState,
)
from ._models.overview.activity import ActivityEntry, ActivityFinding
from ._models.overview.overview import Overview, OverviewEnforcer, OverviewHealthItem
from ._models.permission import (
    AgentStop, AskHeldBack, CataloguePermission, FolderClear, FolderRule, FolderSet,
    NamedRule, OpenPlace, OpenPlaceChange, PermissionCatalogue, PermissionClear,
    PermissionRule, RestartNeeded, ScopeAgent, UnreadRule,
)
from ._models.settings import (
    CategoryChange, CategorySetting, PromptTextDeleted, Settings, SettingsChange,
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
from ._models.threat import (
    CommunityStanding, CommunityStats, GraphCount, GraphPage, GraphRow,
    GraphSyncProgress, LookupSource, ThreatMatch, ThreatRule, ThreatStatus,
    TierProgress,
)
from ._record import _Record


@dataclass(frozen=True)
class Health(_Record):
    """The engine's coarse health, readable by any local program: on, degraded or off, what it serves and where its home is. ``proof`` answers a ``nonce`` (the client's check that it is the recorded engine)."""

    state: Literal["on", "degraded", "off"] | str = ""  #: on when the engine answered; off when the client found no engine answering; degraded is in the contract but never sent today.
    api: str = ''  #: The API version the engine serves, such as v1.
    engine_version: str = ''  #: The Blackbox engine's version number.
    home: str = ''  #: The path of the Blackbox home folder this engine serves.
    instance_id: str = ''  #: A random id for this run of the engine; it changes every time the engine starts.
    proof: Optional[str] = None  #: Hex HMAC-SHA256 over the proof context, your nonce, the engine's port and instance_id, under a key derived from the owner key; null with no nonce.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Finding(_Record):
    """One thing Blackbox found in an action: what kind, how severe, which rule tier, and what to do."""

    id: str = ""  #: The threat's identifier; every time the same threat is met shares it (see occurrence for one sighting).
    category: str = ""  #: What kind of threat it is, such as injection, escalation, dependency, fileaccess or skill.
    severity: Literal["info", "low", "medium", "high", "critical"] | str = ""  #: How serious it is, from least to most: info, low, medium, high or critical.
    title: str = ''  #: A short human-readable name for what was found.
    tier: Literal["verified", "community", "heuristic", "custom", "local"] | str = 'custom'  #: Which rules matched: verified (Umanitek's checked graph; may block), community (only flags), heuristic (a built-in guess), custom (a rule on this machine) or local (Blackbox's own checks).
    confirmed: bool = False  #: True when the verified threat graph confirms it; only confirmed findings may block.
    tool: str = ''  #: The name of the agent's tool whose call the finding was met in; empty when none.
    kind: Optional[str] = None  #: The threat record's type, such as malware, vulnerability, historical or flag-only; null when unset.
    rule: str = ''  #: The id of the graph rule that matched; empty for a built-in check and for any caller but the owner.
    advice: str = ''  #: What the agent can do instead, written by Blackbox for its own rules; empty when there is nothing to add.
    at: Optional[float] = None  #: When it was found, in seconds since 1970 (UTC); null when the record has no time.
    agent: str = ''  #: The agent that made the call, such as claude-code or hermes.
    project: str = ''  #: The workspace the finding's row belongs to (for a Hermes row, the Hermes home); the agent's working folder is in folder.
    matched: str = ''  #: The exact value that matched, with secrets removed and cut to 512 characters.
    evidence: str = ''  #: The line of evidence around the match, with secrets removed and cut to 2,000 characters.
    fields: Mapping[str, str] = field(default_factory=dict)  #: The detector's small extra facts as text pairs, with secrets removed (at most 32).
    key: str = ''  #: The key a screen groups by: one threat, however many detector rows share it.
    blocking: bool = False  #: In a verdict, true when this finding is a reason the call is blocked.
    rank: int = 0  #: Which of the rows sharing a key stands for the threat on screen; the highest wins.
    event: str = ''  #: The hook event it was met in, such as pre_tool_call.
    decision: str = ''  #: What the hook decided, block or flag; empty for older records.
    found_in: str = ''  #: Where an injection was met: in-fetched-page, in-tool-output, in-user-prompt or in-skill; empty otherwise.
    session: str = ''  #: The agent session the call belonged to; empty when unknown.
    folder: str = ''  #: The folder the agent was working in; empty when unknown.
    after_install: bool = False  #: True when an install that had already happened set it off.
    occurrence: str = ''  #: This one sighting's id (128 random bits, hex); empty in records written before it existed.
    source: Literal["public", "community", "heuristic", "custom", "llm", "secret", "engine", "helper", ""] | str = 'heuristic'  #: Where the rule came from: public, community, heuristic, custom, llm (the AI reviewer), secret, engine or helper; empty for any caller but the owner.
    host_agent: str = ''  #: The named agent inside its host program (agent is the host); empty when none is named.
    tool_call_id: str = ''  #: The id of the one tool call it was met in; empty when the record names none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Verdict(_Record):
    """Blackbox's judgement of one action. ``checked`` is False when the engine could not judge it (the client then applies its fail-open policy); ``ask_id`` names the question put to the person."""

    _NESTED: ClassVar[dict[str, type]] = {"findings": Finding}

    decision: Literal["allow", "flag", "ask", "block"] | str = ""  #: What to do with the action: allow it, flag it (run it but report) or block it; ask is in the contract but not sent yet.
    checked: bool = True  #: False when the engine could not judge the action; your client's fail-open policy then decides.
    reason: str = ''  #: Why, in a few words: the first finding's title; empty when nothing was found.
    message: str = ''  #: The words to show the agent or person about this verdict; empty when there is nothing to say.
    findings: tuple[Finding, ...] = ()  #: Every finding behind the decision; empty when the action is clean.
    overridden: bool = False  #: True when a local override on this machine turned a block into a flag.
    ask_id: Optional[str] = None  #: Reserved for an ask decision: the engine does not send ask yet, so this is always null today.
    doc_url: str = ''  #: A help page about this verdict; empty when there is none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CheckRequest(_Record):
    """An action to judge: the tool and its arguments as the agent would run it. ``args`` is the one free-form object in the contract, because every tool has its own arguments. ``agent`` is the label a developer's own agent gives itself (always ``custom:<name>``; the engine binds it to the calling program on first use and never lets it name a catalogue agent)."""

    tool: str = ""  #: The name of the tool the agent wants to call.
    args: Mapping[str, object] = field(default_factory=dict)  #: The tool's arguments exactly as the agent would pass them, as a JSON object.
    cwd: str = ''  #: The folder the action would run in; empty when it has none.
    agent: Optional[str] = None  #: Your own agent's label, always custom:<name>; null to be judged as the calling program.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AskChoice(_Record):
    """One answer a person is offered for an ask, in the words every client shows: ``once``, ``agent`` (this agent type), ``all`` (every agent) or ``deny``."""

    choice: Literal["once", "agent", "all", "deny"] | str = ""  #: The answer: once (this time only), agent (this agent type), all (every agent) or deny.
    label: str = ''  #: The words to show the person for this answer.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Ask(_Record):
    """An agent asked for a permission it does not have; the person answers it. ``detail`` is text the person must read before answering (empty for most). ``answers`` are the ones to offer, ``default`` the one to suggest, and ``project_choice`` the project a lasting allow (``agent``, ``all``) may be kept to ("" when none). The OWNER's alone ("" for an agent reading or opening its own ask): the permission's ``name`` and what allowing it can ``cost``, the asker's product name (``agent_name``), the ``project`` it asked in and File Shield's sentence for the person (``text``: "Codex in ~/shop wants to use Docker.", the host or item asked for quoted and capped)."""

    _NESTED: ClassVar[dict[str, type]] = {"answers": AskChoice}

    id: str = ""  #: The ask's id; send it back with the person's answer.
    agent: str = ""  #: The agent that asked for the permission.
    capability: str = ""  #: The permission the agent wanted but does not have.
    what: str = ''  #: What the agent was doing when it asked; empty when it did not say.
    state: Literal["waiting", "allowed", "denied", "expired"] | str = 'waiting'  #: Where the ask stands: waiting for the person, allowed or denied (expired is in the contract but never set today).
    asked_at: float = 0.0  #: When the agent asked, in seconds since 1970 (UTC).
    detail: str = ''  #: The sentence the person should read before answering; empty when there is none.
    answers: tuple[AskChoice, ...] = ()  #: The answers to offer the person, each with its words.
    default: str = ''  #: The answer to suggest (once, agent, all or deny); empty when none is suggested.
    project_choice: str = ''  #: The project a lasting allow (agent or all) may be kept to; empty when none.
    name: str = ''  #: The permission's plain name; empty for any caller but the owner.
    cost: str = ''  #: What allowing it can cost the person; empty for any caller but the owner.
    agent_name: str = ''  #: The asking agent's product name; empty for any caller but the owner.
    project: str = ''  #: The project the agent asked in; empty for any caller but the owner.
    text: str = ''  #: The sentence for the person about the ask, the asked item quoted and capped; empty for any caller but the owner.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AskRequest(_Record):
    """What an agent asks for: one capability, what it is for, and why."""

    capability: str = ""  #: The permission the agent asks for.
    what: str = ''  #: What the agent wants it for; empty when it does not say.
    reason: str = ''  #: Why the agent needs it, in its own words; empty when it does not say.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AskAnswer(_Record):
    """The person's answer to an ask: allow this ``once``, for this ``agent`` type, for ``all`` agents, ``always`` (this agent in this project: an older client's answer), or ``deny``. ``project``: keep an ``agent`` or ``all`` allow to the ask's project (``Ask.project_choice``). Every allow waits for the person; deny applies at once."""

    answer: Literal["once", "agent", "all", "always", "deny"] | str = ""  #: Allow once, for this agent type, for all agents, always (this agent in this project, older clients), or deny.
    project: bool = False  #: True to keep an agent or all allow to the ask's project only.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Approval(_Record):
    """A change held for the person's confirmation (a weakening change). It applies only once they say yes, and only as it was asked."""

    id: str = ""  #: The held change's id.
    summary: str = ''  #: Every reason the change turns protection down, joined into one line.
    state: Literal["waiting", "approved", "denied", "expired"] | str = 'waiting'  #: Where it stands: waiting for the person, approved, denied or expired.
    expires_at: float = 0.0  #: When it expires if nobody answers, in seconds since 1970 (UTC); 0 when unknown.
    reasons: tuple[str, ...] = ()  #: Each reason the change turns protection down, as the person is shown them.
    route: str = ''  #: The route the held change was sent to; empty once it is no longer held.
    body_sha256: str = ''  #: The SHA-256 (hex) of the exact request body held; a companion app's signed answer covers it.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ApprovalAnswer(_Record):
    """A companion app's signed answer to a held change (the proof is made with its paired key)."""

    approve: bool = False  #: True to approve the held change, false to deny it.
    proof: str = ""  #: The companion app's HMAC-SHA256 signature of the answer, made with its paired key.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ApprovalChallenge(_Record):
    """``blackbox approve``'s one-time challenge for one held change: the person confirms it from their own terminal when root writes *nonce* into *folder* (the root-owned folder the engine checks)."""

    nonce: str = ""  #: A one-time value the person writes, as root, into the folder to confirm the change.
    folder: str = ""  #: The root-owned folder the engine checks for the nonce.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Pairing(_Record):
    """Whether a companion app's key is paired, and where the person can confirm a held change: in the system's own dialog (``confirm_here``) or with ``blackbox approve`` in a terminal (``confirm_in_terminal``)."""

    paired: bool = False  #: True when a companion app's key is paired with this engine.
    confirm_here: bool = False  #: True when the person can confirm a held change in the system's own dialog.
    confirm_in_terminal: bool = False  #: True when the person can confirm a held change with blackbox approve in a terminal.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PairingRequest(_Record):
    """A companion app's key to pair (64 hex characters: 32 bytes), with ``proof``, the key in force's signature of the new key (``HMAC-SHA256(current, "pair:<new key hex>")``), when one is paired; without it a key is held for the person."""

    key: str = ""  #: The companion app's new key: 64 hex characters (32 bytes).
    proof: str = ''  #: The current key's HMAC-SHA256 of the new key; empty when none is paired, and the key then waits for the person.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Permission(_Record):
    """One capability's setting for an agent (or every agent) and a project (or every project)."""

    capability: str = ""  #: The permission this setting is for.
    mode: Literal["allow", "ask", "block"] | str = ""  #: What happens when an agent uses it: allow, ask the person, or block.
    agent: Optional[str] = None  #: The agent the setting applies to; null for every agent.
    project: Optional[str] = None  #: The project the setting applies to; null for every project.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PermissionChange(_Record):
    """Set one capability for some agents: tightening applies at once, loosening waits for the person. ``ports`` (``local-ports`` only, 1-65535, at most 32): the localhost ports still reachable while it is blocked; a port added is a loosening."""

    capability: str = ""  #: The permission to set.
    mode: Literal["allow", "ask", "block"] | str = ""  #: The new mode: allow, ask or block; a loosening waits for the person, a tightening applies at once.
    agents: tuple[str, ...] = ()  #: The agents to set it for; empty for every agent.
    project: Optional[str] = None  #: The project to set it for; null for every project.
    ports: tuple[int, ...] = ()  #: For local-ports only: up to 32 localhost ports (1-65535) still reachable while it is blocked.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ProtectionState(_Record):
    """Whether the person stopped Blackbox (every agent's hooks then pass everything and record nothing) and since when (``blackbox stop`` / ``start``; the dashboard's Stop)."""

    stopped: bool = False  #: True when the person stopped Blackbox: agents' hooks then pass everything and record nothing.
    since: Optional[float] = None  #: When the stop was confirmed, in seconds since 1970 (UTC); null when not stopped or the time cannot be read.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ProtectionChange(_Record):
    """Stop protection (``true``: waits for the person) or turn it back on (``false``: at once)."""

    stopped: bool = False  #: True to stop protection (waits for the person), false to turn it back on at once.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ListingAccepted(_Record):
    """The person accepted that verified threat records the DKG node listed before are gone: how many were accepted, and how many the node still lists (those stay checked)."""

    accepted: int = 0  #: How many verified threat records that the threat-graph node no longer lists the person accepted as gone.
    still_listed: int = 0  #: How many of them the node still lists; those stay checked.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Event(_Record):
    """One thing that happened, in order. ``cursor`` resumes after it; ``ref`` names what it is about (a finding, an ask, an approval, a shield). A ``gap`` event says events from ``gap_from`` to ``gap_to`` can no longer be read — never a silent skip."""

    cursor: str = ""  #: Where this event sits in the log; pass it back to read the events after it.
    kind: Literal["finding", "verdict.blocked", "ask.waiting", "ask.answered", "approval.waiting", "approval.done", "shield.changed", "protection.changed", "health.changed", "gap"] | str = ""  #: What happened: today the engine sends finding (a new finding) and gap (events were lost); the contract's other kinds are reserved.
    at: float = 0.0  #: When it happened, in seconds since 1970 (UTC).
    ref: str = ''  #: For a finding, the threat's identifier (as in Finding.id); empty for a gap.
    summary: str = ''  #: A short line saying what happened.
    gap_from: Optional[str] = None  #: For a gap event, the first cursor that can no longer be read; null otherwise.
    gap_to: Optional[str] = None  #: For a gap event, the last cursor that can no longer be read; null otherwise.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Job(_Record):
    """A long call (a sync, a rescan) running in the engine; ask it again by ``id`` until it is done. *progress*: how far it is, 0 to 1 (None while it can not tell); *message*: what it is doing now, in words ("" none)."""

    id: str = ""  #: The job's id; ask for it again by this id until it is done.
    kind: str = ''  #: What the job does, such as threats.sync or agents.rescan.
    state: Literal["running", "done", "failed"] | str = 'running'  #: Where it stands: running, done or failed.
    started_at: float = 0.0  #: When it started, in seconds since 1970 (UTC).
    finished_at: Optional[float] = None  #: When it ended, in seconds since 1970 (UTC); null while it runs.
    error_code: Optional[str] = None  #: Why it failed, as an error code; null unless it failed.
    progress: Optional[float] = None  #: How far it is, from 0 to 1; null while it cannot tell.
    message: str = ''  #: What it is doing now, in words (at most 200 characters); empty when it says nothing.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class HookAnswer(_Record):
    """The engine's answer to one agent hook event (the hook runner's ``hooks.event``): ``decision`` is ``block`` for an action stopped (``message`` says why, for the agent), ``flag`` or ``allow`` otherwise (empty when the event decides nothing); ``note`` is what an agent is told after a tool ran; ``recorded`` whether the event was recorded as that agent's (only an event from its own hook runner is)."""

    decision: str = ''  #: block when the action is stopped, flag or allow otherwise; empty when the event decides nothing.
    message: str = ''  #: For a block, why, in words for the agent; empty otherwise.
    note: str = ''  #: What the agent is told after a tool ran; empty when there is nothing to tell.
    recorded: bool = False  #: True when the event was recorded as that agent's, which only its own hook runner can do.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ErrorBody(_Record):
    """Why a request failed: a stable ``code``, words for people, a help page and the request's id. ``param``: the request field refused, for ``invalid_request`` ("scope.folder", "rules[2]"; "" when no one field is)."""

    code: Literal["engine_unavailable", "engine_starting", "engine_identity_unproven", "engine_too_old", "not_authorized", "scope_refused", "agent_cannot_change", "read_only_view", "caller_unverified", "agent_not_trusted", "approval_denied", "approval_expired", "not_found", "invalid_request", "query_limit", "too_large", "rate_limited", "graph_unavailable", "internal", "conversation_text_off", "idempotency_key_reused", "addon_unavailable"] | str = ""  #: A stable error code that says why the request failed; each has its own help page.
    message: str = ''  #: Why it failed, in words for people.
    doc_url: str = ''  #: The help page for this error code.
    request_id: str = ''  #: The request's id, to quote when looking for it in the logs.
    retryable: bool = False  #: True when the same request may succeed if sent again later.
    details: Mapping[str, str] = field(default_factory=dict)  #: Extra facts about the failure as text pairs; empty when there are none.
    param: str = ''  #: For invalid_request, the request field refused (such as rules[2]); empty when no one field is.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FindingConversation(_Record):
    """One finding occurrence. ``conversation``, ``tool_input`` and ``tool_result`` (what the tool answered) are filled only when asked for (``include=conversation``) and allowed; ``included`` says which it was, and ``truncated`` that the kept text was cut short when it was recorded."""

    _NESTED: ClassVar[dict[str, type]] = {"finding": Finding, "conversation": ConversationTurn}

    finding: Finding = field(default_factory=Finding)  #: The finding this sighting is of.
    included: bool = False  #: True when the conversation was asked for and allowed, so the fields below are filled.
    conversation: tuple[ConversationTurn, ...] = ()  #: The turns around the finding; empty unless included.
    tool_input: str = ''  #: The tool call's input, with secrets removed; empty unless included.
    tool_result: str = ''  #: What the tool answered, with secrets removed; empty unless included.
    truncated: bool = False  #: Always false today: nothing marks kept text as cut short; text cut at its size limit ends with ...[truncated] instead.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ActivityEntry", "ActivityFinding", "AdditionChange", "AddressBlock", "AddressUnblock", "Agent", "AgentAction", "AgentAttachCoverage", "AgentCoverage", "AgentFacet", "AgentHistoryFacets", "AgentHookSession", "AgentHooksChanged", "AgentInstance", "AgentInstructionFile", "AgentMap", "AgentMapCoverage", "AgentMapEntry", "AgentMapEvent", "AgentMapInstalled", "AgentMapLaunch", "AgentMapProfiles", "AgentMapScope", "AgentMapSource", "AgentMapTerm", "AgentMcpServer", "AgentProblem", "AgentProcess", "AgentProfile", "AgentProfileDetail", "AgentProtectAll", "AgentProtection", "AgentScopeSettings", "AgentStop", "AgentUnprotectedRun", "AppConnection", "AppTraffic", "Approval", "ApprovalAnswer", "ApprovalChallenge", "Ask", "AskAnswer", "AskChoice", "AskHeldBack", "AskRequest", "AttachedAgent", "AutoBlock", "Battery", "BlockedAddress", "BlockedName", "BruteForce", "CataloguePermission", "CategoryChange", "CategorySetting", "CheckRequest", "CommunityStanding", "CommunityStats", "ConnectedAgent", "ConversationTurn", "DeliveredCursor", "DeliveredMark", "DiskUse", "EnforcerStatus", "ErrorBody", "Event", "ExportedInstance", "ExposedListener", "ExposureView", "FailedLogin", "FileChange", "FileRefusal", "Finding", "FindingConversation", "FolderClear", "FolderRule", "FolderSet", "Freeze", "FreezeStatus", "GraphCount", "GraphPage", "GraphRow", "GraphState", "GraphSyncProgress", "Health", "HookAnswer", "Job", "KeptPrompt", "LeaseRequest", "ListSizeAcceptance", "ListingAccepted", "LocalEvent", "LocalGraph", "LocalSession", "LocalThreat", "LookupSource", "MemoryUse", "NamedRule", "NetworkAlert", "NetworkInterface", "NetworkOverview", "NetworkTraffic", "Notice", "NotificationDelivery", "NotificationFeed", "NotificationLease", "NotificationPolicy", "NotificationPolicyChange", "NotificationTest", "NotifierState", "OpenInSandbox", "OpenPlace", "OpenPlaceChange", "Overview", "OverviewEnforcer", "OverviewHealthItem", "Pairing", "PairingRequest", "Permission", "PermissionCatalogue", "PermissionChange", "PermissionClear", "PermissionRule", "PostureCheck", "PostureFix", "PostureFixes", "PostureRefreshRequested", "PostureView", "ProgramSignature", "PromptTextDeleted", "PromptTextState", "ProtectRequest", "ProtectedItem", "ProtectionChange", "ProtectionState", "PublicList", "RemoteAccess", "RemoteAlert", "RemoteLock", "RemoteProcess", "RemoteService", "RemoteSession", "RemoteSettingsChange", "RemoteTool", "RemoteWho", "RestartNeeded", "SandboxAgent", "SandboxApp", "SandboxLaunch", "SandboxLayer", "SandboxOpened", "SandboxStatus", "ScopeAgent", "SessionEnd", "SessionEndRequested", "Settings", "SettingsChange", "ShieldAddition", "ShieldAdditionInfo", "ShieldEvent", "ShieldEventFact", "ShieldEventSession", "ShieldEventStep", "ShieldOption", "ShieldRow", "ShieldSection", "ShieldSettingField", "ShieldSettingOption", "ShieldSettingUnread", "ShieldSettingValues", "ShieldSettingsChange", "ShieldSettingsForm", "ShieldStatus", "SshAccessStatus", "SshApproval", "SshControl", "SshKey", "SshKeyApproval", "SshKeyChoice", "SshKeyRemoval", "SshKeyRemovalRequested", "SshLogin", "SshNote", "SshOrganisation", "SshSettingsChange", "SshUnreadable", "StartupItem", "SystemStatus", "TamperGuardChange", "TamperGuardState", "TamperStatus", "ThreatMatch", "ThreatRule", "ThreatStatus", "TierProgress", "Unfreeze", "UnreadRule", "Verdict", "WatchSuggestion"]
