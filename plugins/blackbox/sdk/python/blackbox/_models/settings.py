"""The engine SDK's settings screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/settings_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class NotificationPolicy(_Record):
    """What reaches the person as notifications — the engine's notification policy's own switches: all of them (``enabled``), security notices (on by default; turning them off waits for the person), an agent starting and ending (``lifecycle``) and a periodic summary (``digest``). Per-agent mutes and quiet hours stay on the dashboard's notification page."""

    enabled: bool = True
    security: bool = True
    lifecycle: bool = False
    digest: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CategorySetting(_Record):
    """One detection category's policy: its ``key`` (``injection``, ``escalation``, … — its name on the screen is in ``Settings.category_labels``), whether it is ``enabled`` and the lowest severity it flags (``min_severity``)."""

    key: str = ""
    enabled: bool = True
    min_severity: str = 'info'
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CategoryChange(_Record):
    """One detection category to change, by its ``key``; a field left out stays as it is. Turning a category off, or raising the severity it flags from, waits for the person."""

    key: str = ""
    enabled: Optional[bool] = None
    min_severity: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Settings(_Record):
    """The protection settings a client may read and set (sharing consent is not one: only the person gives it, never a client)."""

    _NESTED: ClassVar[dict[str, type]] = {"notifications": NotificationPolicy, "categories": CategorySetting}

    mode: str = ""
    block_severity: str = 'critical'
    notifications: NotificationPolicy = field(default_factory=NotificationPolicy)
    conversation_text: str = 'off'
    conversation_text_until: Optional[float] = None
    auto_attach: Optional[bool] = None
    record_prompt_text: bool = False
    history_days: int = 30
    categories: tuple[CategorySetting, ...] = ()
    category_labels: Mapping[str, str] = field(default_factory=dict)
    protected_paths: tuple[str, ...] = ()
    default_protected_paths: tuple[str, ...] = ()
    discover: bool = True
    osv_lookup: bool = True
    community_sandbox: bool = False
    report_min_severity: str = 'high'
    sharing_on: Optional[bool] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SettingsChange(_Record):
    """The settings to change; a field left out stays as it is. Lowering protection waits for the person."""

    _NESTED: ClassVar[dict[str, type]] = {"notifications": NotificationPolicy, "categories": CategoryChange}

    mode: Optional[str] = None
    block_severity: Optional[str] = None
    notifications: Optional[NotificationPolicy] = None
    conversation_text: Optional[str] = None
    auto_attach: Optional[bool] = None
    record_prompt_text: Optional[bool] = None
    history_days: Optional[int] = None
    categories: tuple[CategoryChange, ...] = ()
    protected_paths: Optional[tuple[str, ...]] = None
    discover: Optional[bool] = None
    osv_lookup: Optional[bool] = None
    community_sandbox: Optional[bool] = None
    report_min_severity: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PromptTextState(_Record):
    """Whether the text of the person's prompts is kept, as the agents' pages say it: how many timeline entries hold kept text now (``stored``), when the recording switch last changed (``since``; None: never) and the state in one plain sentence (``statement``). The switch itself is ``Settings.record_prompt_text``."""

    stored: int = 0
    since: Optional[float] = None
    statement: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PromptTextDeleted(_Record):
    """What deleting the kept prompt text did: how many timeline entries lost their text (``deleted``) and the state after (``prompt_text``). The entries themselves stay, and so do the findings and the audit trail."""

    _NESTED: ClassVar[dict[str, type]] = {"prompt_text": PromptTextState}

    deleted: int = 0
    prompt_text: PromptTextState = field(default_factory=PromptTextState)
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["CategoryChange", "CategorySetting", "NotificationPolicy", "PromptTextDeleted", "PromptTextState", "Settings", "SettingsChange"]
