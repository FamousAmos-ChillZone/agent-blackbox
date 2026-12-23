"""The public records of the engine SDK: what every ``/api/v1`` answer and request holds (design §5.2).

Each is a frozen dataclass of plain types — ``str``, ``int``, ``float``, ``bool``, ``Optional[...]``,
``tuple[X, ...]`` of a plain type or another record, and ``Mapping[str, str]``. A field with a fixed set of
values names them with :func:`one_of`; the spec and the client's models are generated from these
(``engine.contract``), so this file is the ONE place a public field is defined. Inside v1 a record only
gains optional fields; a client keeps what it does not know in ``.extra``.

What each is built from in today's engine (the services in ``engine`` do the mapping):

* ``Finding``  — ``detection.Finding`` (``source`` "public" is the tier "verified"; no ``evidence`` or
  ``fields``: the SDK carries what a person or program decides on, never matched text it need not see);
* ``Verdict``  — ``guard.ToolCallVerdict``, with "ask" as a decision of its own;
* ``Ask``      — a sandbox ``PermissionRequest`` (an agent wanted a permission it does not have);
* ``Approval`` — a change held by the approvals gate for the person;
* ``Permission``, ``ShieldStatus``, ``ThreatStatus``, ``Settings`` — the dashboard's reads (``Agent`` is in ``agent_records``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Optional

from .notification_records import NotificationPolicy, NotificationPolicyChange
from .shield_records import (
    FreezeStatus, ShieldOption, ShieldRow, ShieldSection, ShieldStatus, SshAccessStatus, SshControl, SshKey, SshLogin,
    SshNote, SshOrganisation, SshUnreadable,
)

#: The field metadata key that names a field's allowed values.
CHOICES = "choices"
SEVERITIES = ("info", "low", "medium", "high", "critical")   # kernel.constants.SEVERITY_ORDER
TIERS = ("verified", "community", "heuristic", "custom", "local")
#: A finding's rule source, the detector's own word (``Finding.source``).
SOURCES = ("public", "community", "heuristic", "custom", "llm", "secret", "engine", "helper")
MODES = ("audit", "block")
#: Every code a v1 answer may carry (design §5.3), ``ErrorBody.code``'s known values; ``engine.errors.CODES`` is this.
#: Adding one: add it here, in both clients' tables, and a help page.
ERROR_CODES = ("engine_unavailable", "engine_identity_unproven", "engine_too_old", "not_authorized", "scope_refused",
               "agent_cannot_change", "read_only_view", "caller_unverified", "agent_not_trusted", "approval_denied",
               "approval_expired", "not_found", "invalid_request", "query_limit", "too_large", "rate_limited",
               "graph_unavailable", "internal", "conversation_text_off", "idempotency_key_reused",
               "addon_unavailable")


def one_of(*values: str, default: object = None):
    """A field whose value is one of *values* (``default`` when the field may be left out)."""
    metadata = {CHOICES: tuple(values)}
    return field(metadata=metadata) if default is None else field(default=default, metadata=metadata)


@dataclass(frozen=True)
class Health:
    """The engine's coarse health, readable by any local program: on, degraded or off, what it serves and
    where its home is. ``proof`` answers a ``nonce`` (the client's check that it is the recorded engine)."""

    state: str = one_of("on", "degraded", "off")
    api: str = ""
    engine_version: str = ""
    home: str = ""
    instance_id: str = ""
    proof: Optional[str] = None


@dataclass(frozen=True)
class Finding:
    """One thing Blackbox found in an action: what kind, how severe, which rule tier, and what to do."""

    id: str
    category: str
    severity: str = one_of(*SEVERITIES)
    title: str = ""
    tier: str = one_of(*TIERS, default="custom")
    confirmed: bool = False
    tool: str = ""
    kind: Optional[str] = None
    rule: str = ""
    advice: str = ""
    #: When it was found (unix seconds), and the agent and project folder of the call that made it.
    at: Optional[float] = None
    agent: str = ""
    project: str = ""
    #: The exact indicator that matched, the evidence line and the detector's small extras — each redacted and
    #: size-capped as the audit log writes them (``audit.sanitize_text``).
    matched: str = ""
    evidence: str = ""
    fields: Mapping[str, str] = field(default_factory=dict)
    #: The key the dashboard de-duplicates by: one threat, however many detector rows (``audit.finding_display``).
    key: str = ""
    #: In a Verdict: this finding is why the call is blocked.
    blocking: bool = False
    #: Which of the rows sharing a ``key`` stands for the threat on screen (the highest wins; ``audit.finding_display``).
    rank: int = 0
    #: What happened, as the audit log recorded it: the hook event, what the hook decided (``block`` / ``flag``; ""
    #: for older rows), where an injection was met (a closed word), the agent's session, the folder the agent works
    #: in, and whether an install that already landed set it off. The conversation snapshot (``context``) is never
    #: here (DEC-290 makes it an owner-only capability of its own). But a finding met IN the person's prompt
    #: (``found_in == "in-user-prompt"``) holds up to 200 characters of their words in ``evidence`` and ``matched``:
    #: only the owner sees those — every other caller gets ``verdicts.agent_view`` (the privacy review, item 5).
    event: str = ""
    decision: str = ""
    found_in: str = ""
    session: str = ""
    folder: str = ""
    after_install: bool = False
    #: This time it was met: 128 random bits, hex, one per finding row (DEC-290). ``id`` names the threat, so two
    #: sessions' rows share it; the conversation around ONE of them is read by this. "" in a row written before it.
    occurrence: str = ""
    #: Where the rule came from in the detector's own word (finer than ``tier``, which folds the built-in ones into
    #: "local"): public, community, heuristic, custom, llm (the AI reviewer), secret, engine or helper. "" for any
    #: caller but the owner: it would tell an agent which detector caught it (S6, as the rule id).
    source: str = one_of(*SOURCES, "", default="heuristic")
    #: The agent inside its host that met it (an OpenClaw agent's name; ``agent`` is the host), "" when none is named.
    host_agent: str = ""


@dataclass(frozen=True)
class Verdict:
    """Blackbox's judgement of one action. ``checked`` is False when the engine could not judge it (the
    client then applies its fail-open policy); ``ask_id`` names the question put to the person."""

    decision: str = one_of("allow", "flag", "ask", "block")
    checked: bool = True
    reason: str = ""
    message: str = ""
    findings: tuple[Finding, ...] = ()
    overridden: bool = False
    ask_id: Optional[str] = None
    doc_url: str = ""


@dataclass(frozen=True)
class CheckRequest:
    """An action to judge: the tool and its arguments as the agent would run it. ``args`` is the one
    free-form object in the contract, because every tool has its own arguments. ``agent`` is the label a
    developer's own agent gives itself (always ``custom:<name>``; the engine binds it to the calling program
    on first use and never lets it name a catalogue agent)."""

    tool: str
    args: Mapping[str, object] = field(default_factory=dict)
    cwd: str = ""
    agent: Optional[str] = None


@dataclass(frozen=True)
class AskChoice:
    """One answer a person is offered for an ask, in the words every client shows: ``once``, ``agent`` (this agent type),
    ``all`` (every agent) or ``deny``."""

    choice: str = one_of("once", "agent", "all", "deny")
    label: str = ""


@dataclass(frozen=True)
class Ask:
    """An agent asked for a permission it does not have; the person answers it. ``detail`` is text the
    person must read before answering (empty for most). ``answers`` are the ones to offer, ``default`` the one to
    suggest, and ``project_choice`` the project a lasting allow (``agent``, ``all``) may be kept to ("" when none).
    The OWNER's alone ("" for an agent reading or opening its own ask): the permission's ``name`` and what allowing it
    can ``cost``, the asker's product name (``agent_name``), the ``project`` it asked in and File Shield's sentence for
    the person (``text``: "Codex in ~/shop wants to use Docker.", the host or item asked for quoted and capped)."""

    id: str
    agent: str
    capability: str
    what: str = ""
    state: str = one_of("waiting", "allowed", "denied", "expired", default="waiting")
    asked_at: float = 0.0
    detail: str = ""
    answers: tuple[AskChoice, ...] = ()
    default: str = ""
    project_choice: str = ""
    name: str = ""
    cost: str = ""
    agent_name: str = ""
    project: str = ""
    text: str = ""


@dataclass(frozen=True)
class AskRequest:
    """What an agent asks for: one capability, what it is for, and why."""

    capability: str
    what: str = ""
    reason: str = ""


@dataclass(frozen=True)
class AskAnswer:
    """The person's answer to an ask: allow this ``once``, for this ``agent`` type, for ``all`` agents, ``always`` (this
    agent in this project: an older client's answer), or ``deny``. ``project``: keep an ``agent`` or ``all`` allow to
    the ask's project (``Ask.project_choice``). Every allow waits for the person; deny applies at once."""

    answer: str = one_of("once", "agent", "all", "always", "deny")
    project: bool = False


@dataclass(frozen=True)
class Approval:
    """A change held for the person's confirmation (a weakening change). It applies only once they say
    yes, and only as it was asked."""

    id: str
    summary: str = ""
    state: str = one_of("waiting", "approved", "denied", "expired", default="waiting")
    expires_at: float = 0.0
    #: Each reason the change turns protection down, as the person is shown them (``summary`` joins them).
    reasons: tuple[str, ...] = ()
    #: The change it holds: the route it was sent to ("" once it is no longer held).
    route: str = ""
    #: The SHA-256 (hex) of the exact body held: with ``id`` and ``route``, what a companion app's answer signs
    #: (``<approve|deny>:<id>:<route>:<body_sha256>``, HMAC-SHA256 with its paired key).
    body_sha256: str = ""


@dataclass(frozen=True)
class ApprovalChallenge:
    """``blackbox approve``'s one-time challenge for one held change: the person confirms it from their own
    terminal when root writes *nonce* into *folder* (the root-owned folder the engine checks)."""

    nonce: str
    folder: str


@dataclass(frozen=True)
class ApprovalAnswer:
    """A companion app's signed answer to a held change (the proof is made with its paired key)."""

    approve: bool
    proof: str


@dataclass(frozen=True)
class Permission:
    """One capability's setting for an agent (or every agent) and a project (or every project)."""

    capability: str
    mode: str = one_of("allow", "ask", "block")
    agent: Optional[str] = None
    project: Optional[str] = None


@dataclass(frozen=True)
class PermissionChange:
    """Set one capability for some agents: tightening applies at once, loosening waits for the person. ``ports``
    (``local-ports`` only, 1-65535, at most 32): the localhost ports still reachable while it is blocked; a port added
    is a loosening."""

    capability: str
    mode: str = one_of("allow", "ask", "block")
    agents: tuple[str, ...] = ()
    project: Optional[str] = None
    ports: tuple[int, ...] = ()


@dataclass(frozen=True)
class ProtectionState:
    """Whether the person stopped Blackbox (every agent's hooks then pass everything and record nothing) and since
    when (``blackbox stop`` / ``start``; the dashboard's Stop)."""

    stopped: bool = False
    since: Optional[float] = None


@dataclass(frozen=True)
class ProtectionChange:
    """Stop protection (``true``: waits for the person) or turn it back on (``false``: at once)."""

    stopped: bool


@dataclass(frozen=True)
class ListingAccepted:
    """The person accepted that verified threat records the DKG node listed before are gone: how many were accepted,
    and how many the node still lists (those stay checked)."""

    accepted: int = 0
    still_listed: int = 0


@dataclass(frozen=True)
class ThreatStatus:
    """The local copy of the threat graph: how current it is and how many rules it holds."""

    state: str = one_of("synced", "syncing", "behind", "unavailable", "unknown")
    verified_rules: int = 0
    community_rules: int = 0
    last_sync: Optional[float] = None


@dataclass(frozen=True)
class ThreatMatch:
    """What the threat graph says about one value (a domain, an address, a package)."""

    value: str
    found: bool = False
    tier: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    title: Optional[str] = None


@dataclass(frozen=True)
class Settings:
    """The protection settings a client may read and set (sharing consent is not one: only the
    person gives it, never a client)."""

    mode: str = one_of(*MODES)
    block_severity: str = one_of(*SEVERITIES, default="critical")
    notifications: NotificationPolicy = field(default_factory=NotificationPolicy)
    #: Who may read the conversation text Blackbox keeps (DEC-290): as it is served NOW (an expired "on" reads what it
    #: falls back to), and when "on" ends while it is in force.
    conversation_text: str = one_of("off", "this-dashboard", "on", default="off")
    conversation_text_until: Optional[float] = None
    auto_attach: Optional[bool] = None   # new agents protected automatically (None: settings not read yet, never "off")
    record_prompt_text: bool = False   # the text of the person's prompts is kept (on this machine, secrets removed)
    history_days: int = 30   # how long the agent history, and any kept text, is kept (1-365 days)


@dataclass(frozen=True)
class SettingsChange:
    """The settings to change; a field left out stays as it is. Lowering protection waits for the person."""

    mode: Optional[str] = None
    block_severity: Optional[str] = None
    notifications: Optional[NotificationPolicyChange] = None   # a field it leaves out stays as it is
    #: "off", "this-dashboard" or "on" (24 hours); each step up waits for the person (DEC-290).
    conversation_text: Optional[str] = None
    auto_attach: Optional[bool] = None   # protect new agents automatically; off waits for the person (protecting switch)
    record_prompt_text: Optional[bool] = None   # keep prompts' text: on waits for the person (a privacy change), off at once
    history_days: Optional[int] = None   # the history's retention, 1-365 days


@dataclass(frozen=True)
class Event:
    """One thing that happened, in order. ``cursor`` resumes after it; ``ref`` names what it is about
    (a finding, an ask, an approval, a shield). A ``gap`` event says events from ``gap_from`` to
    ``gap_to`` can no longer be read — never a silent skip."""

    cursor: str
    kind: str = one_of("finding", "verdict.blocked", "ask.waiting", "ask.answered", "approval.waiting",
                       "approval.done", "shield.changed", "protection.changed", "health.changed", "gap")
    at: float = 0.0
    ref: str = ""
    summary: str = ""
    gap_from: Optional[str] = None
    gap_to: Optional[str] = None


@dataclass(frozen=True)
class Job:
    """A long call (a sync, a rescan) running in the engine; ask it again by ``id`` until it is done. *progress*: how
    far it is, 0 to 1 (None while it can not tell); *message*: what it is doing now, in words ("" none)."""

    id: str
    kind: str = ""
    state: str = one_of("running", "done", "failed", default="running")
    started_at: float = 0.0
    finished_at: Optional[float] = None
    error_code: Optional[str] = None
    progress: Optional[float] = None
    message: str = ""


@dataclass(frozen=True)
class HookAnswer:
    """The engine's answer to one agent hook event (the hook runner's ``hooks.event``): ``decision`` is ``block``
    for an action stopped (``message`` says why, for the agent), ``flag`` or ``allow`` otherwise (empty when the
    event decides nothing); ``note`` is what an agent is told after a tool ran; ``recorded`` whether the event was
    recorded as that agent's (only an event from its own hook runner is)."""

    decision: str = ""
    message: str = ""
    note: str = ""
    recorded: bool = False


@dataclass(frozen=True)
class ErrorBody:
    """Why a request failed: a stable ``code``, words for people, a help page and the request's id. ``param``: the
    request field refused, for ``invalid_request`` ("scope.folder", "rules[2]"; "" when no one field is)."""

    code: str = one_of(*ERROR_CODES)
    message: str = ""
    doc_url: str = ""
    request_id: str = ""
    retryable: bool = False
    details: Mapping[str, str] = field(default_factory=dict)
    param: str = ""


#: Every public record, by name, in the order the spec and the client list them.
MODELS: dict[str, type] = {model.__name__: model for model in (
    Health, Finding, Verdict, CheckRequest, AskChoice, Ask, AskRequest, AskAnswer, Approval, ApprovalAnswer, ApprovalChallenge, Permission,
    PermissionChange, ShieldRow, ShieldSection, ShieldOption, ShieldStatus,
    SshKey, SshLogin, SshUnreadable, SshNote, SshControl, SshOrganisation, FreezeStatus, SshAccessStatus, ProtectionState, ProtectionChange, ListingAccepted, ThreatStatus,
    ThreatMatch, NotificationPolicy, Settings, SettingsChange, Event, Job, HookAnswer, ErrorBody,
)}
