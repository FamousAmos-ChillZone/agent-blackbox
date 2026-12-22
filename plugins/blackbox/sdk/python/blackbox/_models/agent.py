"""The engine SDK's agent screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/agent_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class AgentAction(_Record):
    """One thing an instance did, as its timeline shows it: when, the hook event's ``kind``, the ``tool`` and a short redacted summary of ``what`` it did, Blackbox's ``verdict`` and, for a stop, the ``reason`` the agent was told. ``late``: it arrived after its instance had ended. ``entry_id``: the entry's one id. Never a prompt's text: a prompt the person chose to keep is read by its ``entry_id`` (``agents.kept_prompt``), behind the person's own switch."""

    at: float = 0.0
    kind: str = ''
    tool: str = ''
    what: str = ''
    verdict: str = ''
    reason: str = ''
    late: bool = False
    entry_id: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentInstance(_Record):
    """One agent session (``kind`` "session") or a sub-agent it started ("sub-agent", its session in ``parent``). ``status`` is live, waiting (for its person: ``waiting_for`` says for what) or ended (``ended``, ``end_reason``). ``protection`` is how it runs: in the OS sandbox, only its shells sandboxed, or with Blackbox's hooks only, said in words in ``protection_label``. The counts are its tool calls Blackbox judged, stopped, flagged, and decided to stop too late (they ran). ``root_note`` says when a program it started runs as root. ``type`` is a sub-agent's type (Explore, …) or an agent's --agent name; ``prompts`` how many prompts it was given; ``latest_action`` its newest timeline entry (``last_action`` the same as one summary line). ``cwd`` (its working folder) and ``profile`` (the config home it ran with, "" = the default) are the owner's only: "" for any other caller."""

    _NESTED: ClassVar[dict[str, type]] = {"latest_action": AgentAction}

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
    type: str = ''
    prompts: int = 0
    latest_action: Optional[AgentAction] = None
    cwd: str = ''
    profile: str = ''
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

@dataclass(frozen=True)
class AgentProblem(_Record):
    """What keeps Blackbox's hooks from running in one agent home: its ``kind`` (hooks-off, managed-only, hooks-missing, hook-invalid, unreadable), the ``file`` it is in, in words (``detail``), and whether Blackbox can fix it."""

    kind: str = ""
    file: str = ''
    detail: str = ''
    fixable: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProfile(_Record):
    """One config home of one agent (the owner's: it names folders): its hook config, whether it is the agent's default home, whether Blackbox's hooks are in it, and what keeps them from running there."""

    _NESTED: ClassVar[dict[str, type]] = {"problems": AgentProblem}

    agent: str = ""
    home: str = ""
    config: str = ''
    default: bool = True
    hooked: bool = False
    problems: tuple[AgentProblem, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProcess(_Record):
    """One process (the owner's): whose it is — the ``agent``, its ``instance`` and ``sub_agent``, the agent process ``agent_pid`` and its project ``folder`` — and what it is: its program ``path``, its code signer (``signer_kind``, ``signer``, ``team``; ``verified`` None when it could not be checked; ``notarised``), whether the kernel runs it in a sandbox and whether its program asks for App Sandbox (None: could not tell)."""

    pid: int = 0
    found: bool = False
    agent: str = ''
    instance: str = ''
    sub_agent: str = ''
    agent_pid: int = 0
    folder: str = ''
    path: str = ''
    signer_kind: str = ''
    signer: str = ''
    team: str = ''
    verified: Optional[bool] = None
    notarised: bool = False
    sandboxed: Optional[bool] = None
    app_sandbox: Optional[bool] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentFacet(_Record):
    """One agent a history view can be narrowed to: its id and its display name."""

    id: str = ""
    name: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentHistoryFacets(_Record):
    """What a history view offers to narrow by (``agents.history_facets``): the agents and the project folder names among every ended instance of one kind."""

    _NESTED: ClassVar[dict[str, type]] = {"agents": AgentFacet}

    agents: tuple[AgentFacet, ...] = ()
    projects: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AgentAction", "AgentCoverage", "AgentFacet", "AgentHistoryFacets", "AgentInstance", "AgentProblem", "AgentProcess", "AgentProfile"]
