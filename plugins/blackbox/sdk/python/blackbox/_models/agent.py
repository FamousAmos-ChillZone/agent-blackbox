"""The engine SDK's agent screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/agent_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Optional

from .._record import _Record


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


__all__ = ["AgentCoverage", "AgentInstance"]
