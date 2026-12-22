"""The engine SDK's public records (``records``) and the facts the generators read from them (``schema``).

Usage::

    from plugins.blackbox.engine import models
    models.Verdict(decision="block", reason="verified threat")
    models.MODELS["Finding"]; models.json_schema(models.Finding)

Standard library only: the hot path never imports this, and the records have no behaviour of their
own. Changing a field means regenerating the spec and the client (``python -m
plugins.blackbox.engine.contract``); the drift test fails until both are committed.
"""

from __future__ import annotations

from .agent_records import (
    Agent,
    AgentAction,
    AgentCoverage,
    AgentFacet,
    AgentHistoryFacets,
    AgentInstance,
    AgentInstructionFile,
    AgentMcpServer,
    AgentProblem,
    AgentProcess,
    AgentProfile,
    AgentProfileDetail,
    AgentProtection,
    AgentScopeSettings,
)
from .conversation_records import ConversationTurn, FindingConversation, KeptPrompt
from .file_records import (
    FileChange,
    FileRefusal,
    OpenInSandbox,
    ProtectedItem,
    ProtectRequest,
    SandboxAgent,
    SandboxApp,
    SandboxLaunch,
    SandboxLayer,
    SandboxOpened,
    SandboxStatus,
)
from .permission_records import (
    AgentStop,
    AskHeldBack,
    CataloguePermission,
    FolderClear,
    FolderRule,
    NamedRule,
    OpenPlace,
    OpenPlaceChange,
    PermissionCatalogue,
    PermissionClear,
    PermissionRule,
    RestartNeeded,
    ScopeAgent,
    UnreadRule,
)
from .reading import BadRecord, read_record
from .records import (
    MODELS,
    Approval,
    ApprovalAnswer,
    ApprovalChallenge,
    Ask,
    AskAnswer,
    AskChoice,
    AskRequest,
    CheckRequest,
    ErrorBody,
    Event,
    Finding,
    FreezeStatus,
    Health,
    HookAnswer,
    Job,
    ListingAccepted,
    NotificationPolicy,
    Permission,
    PermissionChange,
    ProtectionChange,
    ProtectionState,
    Settings,
    SettingsChange,
    ShieldOption,
    ShieldRow,
    ShieldSection,
    ShieldStatus,
    SshAccessStatus,
    ThreatMatch,
    ThreatStatus,
    Verdict,
)
from .schema import FieldFact, choices, fields_of, json_schema
from .shield_records import (
    ShieldEvent,
    ShieldEventFact,
    ShieldEventSession,
    ShieldEventStep,
)

MODELS.update({model.__name__: model for model in (Agent, AgentProtection, AgentAction, AgentInstance, AgentCoverage, AgentProblem, AgentProfile,
                                                    AgentProcess, AgentFacet, AgentHistoryFacets, AgentInstructionFile,
                                                    AgentScopeSettings, AgentMcpServer, AgentProfileDetail)})   # a nested record before its user   # the agents screen's records (A3)
MODELS.update({model.__name__: model for model in (ConversationTurn, FindingConversation, KeptPrompt)})   # DEC-290
MODELS.update({model.__name__: model for model in (   # the shields screen's events (§18)
    ShieldEventFact, ShieldEventStep, ShieldEventSession, ShieldEvent)})
MODELS.update({model.__name__: model for model in (   # the File Shield page's records (A2)
    ProtectedItem, FileRefusal, FileChange, SandboxLayer, SandboxLaunch, SandboxAgent, SandboxApp, SandboxStatus,
    ProtectRequest, OpenInSandbox, SandboxOpened)})
MODELS.update({model.__name__: model for model in (   # the permissions card's records (A2 F2)
    AskHeldBack,
    CataloguePermission, PermissionRule, FolderRule, UnreadRule, OpenPlace, RestartNeeded, NamedRule, ScopeAgent,
    PermissionCatalogue, PermissionClear, FolderClear, OpenPlaceChange, AgentStop)})

__all__ = [
    "MODELS",
    "Agent",
    "AgentAction",
    "AgentCoverage",
    "AgentFacet",
    "AgentHistoryFacets",
    "AgentInstance",
    "AgentInstructionFile",
    "AgentMcpServer",
    "AgentProblem",
    "AgentProcess",
    "AgentProfile",
    "AgentProfileDetail",
    "AgentProtection",
    "AgentScopeSettings",
    "AgentStop",
    "Approval",
    "ApprovalAnswer",
    "ApprovalChallenge",
    "Ask",
    "AskAnswer",
    "AskChoice",
    "AskHeldBack",
    "AskRequest",
    "BadRecord",
    "CataloguePermission",
    "CheckRequest",
    "ConversationTurn",
    "ErrorBody",
    "Event",
    "FieldFact",
    "FileChange",
    "FileRefusal",
    "Finding",
    "FindingConversation",
    "FolderClear",
    "FolderRule",
    "FreezeStatus",
    "Health",
    "HookAnswer",
    "Job",
    "KeptPrompt",
    "ListingAccepted",
    "NamedRule",
    "NotificationPolicy",
    "OpenInSandbox",
    "OpenPlace",
    "OpenPlaceChange",
    "Permission",
    "PermissionCatalogue",
    "PermissionChange",
    "PermissionClear",
    "PermissionRule",
    "ProtectRequest",
    "ProtectedItem",
    "ProtectionChange",
    "ProtectionState",
    "RestartNeeded",
    "SandboxAgent",
    "SandboxApp",
    "SandboxLaunch",
    "SandboxLayer",
    "SandboxOpened",
    "SandboxStatus",
    "ScopeAgent",
    "Settings",
    "SettingsChange",
    "ShieldEvent",
    "ShieldEventFact",
    "ShieldEventSession",
    "ShieldEventStep",
    "ShieldOption",
    "ShieldRow",
    "ShieldSection",
    "ShieldStatus",
    "SshAccessStatus",
    "ThreatMatch",
    "ThreatStatus",
    "UnreadRule",
    "Verdict",
    "choices",
    "fields_of",
    "json_schema",
    "read_record",
]
