"""The public records of the agents screen's instances and coverage (engine SDK A3, design §17; DEC-298).

* ``AgentInstance`` — one running or ended agent session or sub-agent, as ``agent_hooks.tracking`` keeps it
  (``agent_hooks.instances``): what the agents screen shows of it. Never a prompt's text, a process id, a full path or
  a sandbox profile: the project is the folder's NAME, the last action its redacted summary.
* ``AgentCoverage`` — one coding agent kind and whether Blackbox's hooks are in it (``agent_hooks.rows``), with how
  many of its processes run with no Blackbox session now.

An agent reads only its OWN instance (security review U1: ``agent_hooks.instance_of``); the coverage is the owner's.
Standard library only, like ``records``; registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .records import one_of


@dataclass(frozen=True)
class AgentAction:
    """One thing an instance did, as its timeline shows it: when, the hook event's ``kind``, the ``tool`` and a short
    redacted summary of ``what`` it did, Blackbox's ``verdict`` and, for a stop, the ``reason`` the agent was told.
    ``late``: it arrived after its instance had ended. ``entry_id``: the entry's one id. Never a prompt's text: a prompt
    the person chose to keep is read by its ``entry_id`` (``agents.kept_prompt``), behind the person's own switch."""

    at: float
    kind: str = ""
    tool: str = ""
    what: str = ""
    verdict: str = one_of("", "allow", "flag", "block", "too-late", default="")
    reason: str = ""
    late: bool = False
    #: This entry's id (``agent_hooks.entry_id``: never its place, which a trim shifts); the kept-prompt read takes it.
    entry_id: str = ""


@dataclass(frozen=True)
class AgentInstance:
    """One agent session (``kind`` "session") or a sub-agent it started ("sub-agent", its session in ``parent``).

    ``status`` is live, waiting (for its person: ``waiting_for`` says for what) or ended (``ended``, ``end_reason``).
    ``protection`` is how it runs: in the OS sandbox, only its shells sandboxed, or with Blackbox's hooks only, said in
    words in ``protection_label``. The counts are its tool calls Blackbox judged, stopped, flagged, and decided to stop
    too late (they ran). ``root_note`` says when a program it started runs as root. ``type`` is a sub-agent's type
    (Explore, …) or an agent's --agent name; ``prompts`` how many prompts it was given; ``latest_action`` its newest
    timeline entry (``last_action`` the same as one summary line). ``cwd`` (its working folder) and ``profile`` (the
    config home it ran with, "" = the default) are the owner's only: "" for any other caller."""

    id: str
    agent: str
    kind: str = one_of("session", "sub-agent")
    status: str = one_of("live", "waiting", "ended")
    started: float = 0.0
    last: float = 0.0
    ended: Optional[float] = None
    end_reason: str = ""
    parent: str = ""
    sub_agents: tuple[str, ...] = ()
    project: str = ""
    task: str = ""
    model: str = ""
    launch: str = ""
    protection: str = one_of("sandboxed", "shells", "hooks", default="hooks")
    protection_label: str = ""
    waiting_for: str = ""
    checked: int = 0
    refused: int = 0
    flagged: int = 0
    too_late: int = 0
    last_action: str = ""
    root_note: str = ""
    type: str = ""
    prompts: int = 0
    latest_action: Optional[AgentAction] = None
    cwd: str = ""
    profile: str = ""


@dataclass(frozen=True)
class AgentCoverage:
    """One coding agent kind (``agent``, its ``name``): whether Blackbox's hooks are in its config (``state``, said in
    ``detail``), its last hook event and how many it sent, and how many of its processes run now with no Blackbox
    session (``unprotected_runs``)."""

    agent: str
    name: str = ""
    state: str = ""
    detail: str = ""
    last_event: Optional[float] = None
    events: int = 0
    unprotected_runs: int = 0


@dataclass(frozen=True)
class AgentProblem:
    """What keeps Blackbox's hooks from running in one agent home: its ``kind`` (hooks-off, managed-only, hooks-missing,
    hook-invalid, unreadable), the ``file`` it is in, in words (``detail``), and whether Blackbox can fix it."""

    kind: str
    file: str = ""
    detail: str = ""
    fixable: bool = False


@dataclass(frozen=True)
class AgentProfile:
    """One config home of one agent (the owner's: it names folders): its hook config, whether it is the agent's
    default home, whether Blackbox's hooks are in it, and what keeps them from running there."""

    agent: str
    home: str
    config: str = ""
    default: bool = True
    hooked: bool = False
    problems: tuple[AgentProblem, ...] = ()


@dataclass(frozen=True)
class AgentProcess:
    """One process (the owner's): whose it is — the ``agent``, its ``instance`` and ``sub_agent``, the agent process
    ``agent_pid`` and its project ``folder`` — and what it is: its program ``path``, its code signer (``signer_kind``,
    ``signer``, ``team``; ``verified`` None when it could not be checked; ``notarised``), whether the kernel runs it in a
    sandbox and whether its program asks for App Sandbox (None: could not tell)."""

    pid: int
    found: bool = False
    agent: str = ""
    instance: str = ""
    sub_agent: str = ""
    agent_pid: int = 0
    folder: str = ""
    path: str = ""
    signer_kind: str = ""
    signer: str = ""
    team: str = ""
    verified: Optional[bool] = None
    notarised: bool = False
    sandboxed: Optional[bool] = None
    app_sandbox: Optional[bool] = None


@dataclass(frozen=True)
class AgentFacet:
    """One agent a history view can be narrowed to: its id and its display name."""

    id: str
    name: str = ""


@dataclass(frozen=True)
class AgentHistoryFacets:
    """What a history view offers to narrow by (``agents.history_facets``): the agents and the project folder names
    among every ended instance of one kind."""

    agents: tuple[AgentFacet, ...] = ()
    projects: tuple[str, ...] = ()


__all__ = ["AgentAction", "AgentCoverage", "AgentFacet", "AgentHistoryFacets", "AgentInstance", "AgentProblem", "AgentProcess",
           "AgentProfile"]
