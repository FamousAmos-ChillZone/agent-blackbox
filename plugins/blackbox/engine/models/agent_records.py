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
class AgentInstance:
    """One agent session (``kind`` "session") or a sub-agent it started ("sub-agent", its session in ``parent``).

    ``status`` is live, waiting (for its person: ``waiting_for`` says for what) or ended (``ended``, ``end_reason``).
    ``protection`` is how it runs: in the OS sandbox, only its shells sandboxed, or with Blackbox's hooks only, said in
    words in ``protection_label``. The counts are its tool calls Blackbox judged, stopped, flagged, and decided to stop
    too late (they ran). ``root_note`` says when a program it started runs as root."""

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


__all__ = ["AgentCoverage", "AgentInstance"]
