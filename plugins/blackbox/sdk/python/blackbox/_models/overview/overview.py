"""The engine SDK's overview screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/overview/overview_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from ..._record import _Record


@dataclass(frozen=True)
class OverviewEnforcer(_Record):
    """Network Shield's enforcer (the system protection helper). ``running`` is true only while the helper is installed and its last report is fresh — measured from the report's age, never a saved flag; ``blocked_total`` is how many lookups it refused and ``firewall_dropped`` how many connections its firewall dropped, since it last started."""

    running: bool = False  #: True only while the system protection helper is installed and its last report is fresh.
    blocked_total: int = 0  #: How many name lookups the helper has refused in all, a running total kept in Network Shield's state file.
    firewall_dropped: int = 0  #: Packets the helper's firewall rules dropped: on Linux since the helper started, on macOS since its rules last loaded; 0 when off.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class OverviewHealthItem(_Record):
    """One health item: what is wrong (``message``) and what to do about it (``what_to_do``). ``kind`` is its class: ``action`` (the person should act), ``security`` or ``info`` (nothing to do, protection unchanged); ``red`` says whether a screen may show it red — never for ``info``."""

    message: str = ''  #: What is wrong, in words for the person.
    what_to_do: str = ''  #: What to do about it.
    red: bool = False  #: True when a screen may show the item in red; never for info.
    kind: Literal["action", "security", "info"] | str = 'info'  #: action (the person should act), security (a protection problem) or info (nothing to do, protection unchanged).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Overview(_Record):
    """The overview. ``today_checked`` is how many agent actions Blackbox checked in the last 24 hours (a rolling window, counted exactly from the activity trail: a finding's own entry is not an action); ``enforcer`` is Network Shield's enforcer; ``items`` the health items, red ones first; ``ruleset_age`` the seconds since the threat ruleset was last synced (null when it never was)."""

    _NESTED: ClassVar[dict[str, type]] = {"enforcer": OverviewEnforcer, "items": OverviewHealthItem}

    today_checked: int = 0  #: How many rows the activity trail holds from the last 24 hours, every row but a finding's own (session starts and prompts count).
    enforcer: OverviewEnforcer = field(default_factory=OverviewEnforcer)  #: Network Shield's enforcer: whether it runs and what it stopped.
    items: tuple[OverviewHealthItem, ...] = ()  #: The health items, red ones first; empty when all is well.
    ruleset_age: Optional[float] = None  #: Seconds since the threat ruleset was last synced; null when it never was.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["Overview", "OverviewEnforcer", "OverviewHealthItem"]
