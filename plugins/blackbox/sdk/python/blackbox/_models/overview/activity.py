"""The engine SDK's activity screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/overview/activity_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping

from ..._record import _Record


@dataclass(frozen=True)
class ActivityFinding(_Record):
    """One finding of an activity entry: its title (secrets removed)."""

    title: str = ''  #: The finding's title, with secrets removed.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ActivityEntry(_Record):
    """One entry of the activity trail. ``at`` is when (unix seconds; 0 when the row has no time), ``event`` the hook event (``pre_tool_call``, ``session_start``, ``flagged`` for a finding's own row, …), ``agent`` the agent that recorded it (``hermes``, ``claude-code``, …), ``tool`` and ``tool_call_id`` the tool call it is about ("" when none), ``decision`` what the hook decided ("" when it recorded none), ``finding_count`` how many findings the row holds and ``findings`` each one's title (at most ``engine.activity.MAX_FINDINGS``)."""

    _NESTED: ClassVar[dict[str, type]] = {"findings": ActivityFinding}

    at: float = 0.0  #: When it happened, in seconds since 1970 (UTC); 0 when the record has no time.
    event: str = ''  #: The hook event, such as pre_tool_call, session_start, or flagged for a finding's own entry.
    agent: str = ''  #: The agent that recorded it, such as hermes or claude-code.
    tool: str = ''  #: The tool the call was to; empty when the entry is about no tool call.
    tool_call_id: str = ''  #: The id of the tool call it is about; empty when none.
    decision: str = ''  #: What the hook decided; empty when it recorded no decision.
    finding_count: int = 0  #: How many findings the entry holds.
    findings: tuple[ActivityFinding, ...] = ()  #: Each finding's title (at most 50).
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ActivityEntry", "ActivityFinding"]
