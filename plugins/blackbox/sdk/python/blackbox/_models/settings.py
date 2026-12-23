"""The engine SDK's settings screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/settings_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record
from .notification import NotificationPolicy, NotificationPolicyChange


@dataclass(frozen=True)
class CategorySetting(_Record):
    """One detection category's policy: its ``key`` (``injection``, ``escalation``, … — its name on the screen is in ``Settings.category_labels``), whether it is ``enabled`` and the lowest severity it flags (``min_severity``)."""

    key: str = ""  #: The detection category's id, such as injection or escalation; its screen name is in category_labels.
    enabled: bool = True  #: Whether this detection category is checked at all.
    min_severity: Literal["info", "low", "medium", "high", "critical"] | str = 'info'  #: The lowest severity this category flags: info, low, medium, high or critical.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CategoryChange(_Record):
    """One detection category to change, by its ``key``; a field left out stays as it is. Turning a category off, or raising the severity it flags from, waits for the person."""

    key: str = ""  #: The id of the detection category to change.
    enabled: Optional[bool] = None  #: Turn the category on or off; null leaves it as it is, and off waits for the person's approval.
    min_severity: Optional[str] = None  #: The new lowest severity it flags (info to critical); null leaves it, and raising it waits for the person.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Settings(_Record):
    """The protection settings a client may read and set (sharing consent is not one: only the person gives it, never a client)."""

    _NESTED: ClassVar[dict[str, type]] = {"notifications": NotificationPolicy, "categories": CategorySetting}

    mode: Literal["audit", "block"] | str = ""  #: How Blackbox acts on a finding: audit records and flags only, block also refuses it at block_severity or above.
    block_severity: Literal["info", "low", "medium", "high", "critical"] | str = 'critical'  #: In block mode, the lowest severity that is refused: info, low, medium, high or critical.
    notifications: NotificationPolicy = field(default_factory=NotificationPolicy)  #: The notification policy: which notices are shown, and when.
    conversation_text: Literal["off", "this-dashboard", "on"] | str = 'off'  #: Who may read the kept conversation text now: off, this-dashboard (Blackbox's own page only) or on (any own program, 24 hours).
    conversation_text_until: Optional[float] = None  #: When "on" for conversation text ends, in seconds since 1970; null when it is not on.
    auto_attach: Optional[bool] = None  #: Whether new agents are protected automatically; null when the settings could not be read yet.
    record_prompt_text: bool = False  #: Whether the text of the person's prompts is kept, on this machine only and with secrets removed.
    history_days: int = 30  #: How many days the agent history, and any kept text, is kept (1 to 365).
    categories: tuple[CategorySetting, ...] = ()  #: Every detection category's policy, in the engine's order.
    category_labels: Mapping[str, str] = field(default_factory=dict)  #: Each detection category's name on the screen, keyed by the category's id.
    protected_paths: tuple[str, ...] = ()  #: The file path patterns File Access protection guards, such as ~/.ssh/*.
    default_protected_paths: tuple[str, ...] = ()  #: The protected path patterns a reset restores; read only.
    discover: bool = True  #: Whether Blackbox discovers new threats; turning it off waits for the person.
    osv_lookup: bool = True  #: Whether packages are checked against the open vulnerability database; off waits for the person.
    community_sandbox: bool = False  #: Whether community shares go to the graph's sandbox lane, which no rule reads; it shares nothing by itself.
    report_min_severity: Literal["info", "low", "medium", "high", "critical"] | str = 'high'  #: The lowest severity a community share is made from: info, low, medium, high or critical.
    sharing_on: Optional[bool] = None  #: Whether community sharing is on now (switch and the person's consent); null when it could not be told. Read only.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SettingsChange(_Record):
    """The settings to change; a field left out stays as it is. Lowering protection waits for the person."""

    _NESTED: ClassVar[dict[str, type]] = {"notifications": NotificationPolicyChange, "categories": CategoryChange}

    mode: Optional[str] = None  #: The new mode, audit or block; null leaves it, and a change that lowers protection waits for the person.
    block_severity: Optional[str] = None  #: The new lowest severity refused in block mode (info to critical); null leaves it as it is.
    notifications: Optional[NotificationPolicyChange] = None  #: A change of the notification policy; fields it leaves out stay as they are.
    conversation_text: Optional[str] = None  #: Who may read the kept conversation text: off, this-dashboard or on (24 hours); each step up waits for the person.
    auto_attach: Optional[bool] = None  #: Protect new agents automatically; null leaves it, and turning it off waits for the person.
    record_prompt_text: Optional[bool] = None  #: Keep the text of the person's prompts; turning it on waits for the person, off applies at once.
    history_days: Optional[int] = None  #: How many days the history is kept (1 to 365); null leaves it as it is.
    categories: tuple[CategoryChange, ...] = ()  #: The detection categories to change; an empty list leaves them all as they are.
    protected_paths: Optional[tuple[str, ...]] = None  #: The whole new list of protected path patterns (at most 100); removing any entry waits for the person.
    discover: Optional[bool] = None  #: Discover new threats or not; null leaves it, and turning it off waits for the person.
    osv_lookup: Optional[bool] = None  #: Check packages against the vulnerability database or not; turning it off waits for the person.
    community_sandbox: Optional[bool] = None  #: Send community shares to the graph's sandbox lane or not; null leaves it as it is.
    report_min_severity: Optional[str] = None  #: The new lowest severity a community share is made from (info to critical); null leaves it.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PromptTextDeleted(_Record):
    """What deleting the kept prompt text did, and only that: how many timeline entries lost their text (``deleted``). The entries themselves stay, and so do the findings and the audit trail. The state after (how many still hold text, the recording switch) is read with ``agents.prompt_text``, never carried here."""

    deleted: int = 0  #: How many timeline entries lost their kept prompt text; the entries, findings and audit trail stay.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["CategoryChange", "CategorySetting", "PromptTextDeleted", "Settings", "SettingsChange"]
