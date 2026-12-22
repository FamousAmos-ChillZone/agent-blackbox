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

from .reading import BadRecord, read_record
from .records import (
    MODELS,
    Agent,
    AgentProtection,
    Approval,
    ApprovalAnswer,
    ApprovalChallenge,
    Ask,
    AskAnswer,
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
from .agent_records import AgentAction, AgentCoverage, AgentInstance, AgentProblem, AgentProcess, AgentProfile
from .schema import FieldFact, choices, fields_of, json_schema

MODELS.update({model.__name__: model for model in (AgentInstance, AgentCoverage, AgentAction, AgentProblem, AgentProfile,
                                                    AgentProcess)})   # the agents screen's records (A3)

__all__ = [
    "MODELS", "Agent", "AgentAction", "AgentCoverage", "AgentInstance", "AgentProblem", "AgentProcess", "AgentProfile", "AgentProtection", "Approval", "ApprovalAnswer", "ApprovalChallenge", "Ask", "AskAnswer", "AskRequest",
    "BadRecord", "CheckRequest", "ErrorBody", "Event", "FieldFact", "Finding", "FreezeStatus", "Health", "HookAnswer", "Job", "ListingAccepted",
    "NotificationPolicy", "Permission", "PermissionChange", "ProtectionChange", "ProtectionState", "Settings", "SettingsChange", "ShieldOption", "ShieldRow", "ShieldSection", "ShieldStatus",
    "SshAccessStatus", "ThreatMatch", "ThreatStatus", "Verdict", "choices", "fields_of", "json_schema",
    "read_record",
]
