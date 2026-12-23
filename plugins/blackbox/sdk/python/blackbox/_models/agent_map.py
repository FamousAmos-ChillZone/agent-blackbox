"""The engine SDK's agent_map screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/agent_map_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class AgentMapTerm(_Record):
    """One protection layer (hooks, sandbox, os) or coverage status (tested, covered-untested, not-covered) and the words that explain it."""

    id: str = ""  #: The layer's id (hooks, sandbox, os) or the status's id (tested, covered-untested, not-covered).
    words: str = ''  #: The words that explain it.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapSource(_Record):
    """A vendor page the agent's row was written from, and when it was read (YYYY-MM-DD)."""

    url: str = ""  #: The address of the vendor page the agent's entry was written from.
    read: str = ''  #: When the page was read, as YYYY-MM-DD.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapProfiles(_Record):
    """Where the agent's profiles live on each operating system."""

    macos: str = ''  #: Where the agent's profiles live on macOS.
    linux: str = ''  #: Where the agent's profiles live on Linux.
    windows: str = ''  #: Where the agent's profiles live on Windows.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapScope(_Record):
    """One config scope of the agent (user, project, managed…): where it is, whether Blackbox's hooks go there, a note."""

    scope: str = ""  #: The config scope's name, such as user, project or managed.
    where: str = ''  #: Where that scope's config file lives.
    hooked: bool = False  #: True when Blackbox's hooks go in this scope.
    note: str = ''  #: A note on the scope; empty when none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapLaunch(_Record):
    """One way the agent is started (interactive, headless, sdk…): how, whether hooks run there, a note."""

    mode: str = ""  #: The launch mode's name, such as interactive, headless or sdk.
    how: str = ''  #: The command or way the agent is started in this mode.
    hooks_run: bool = False  #: True when the agent runs its hooks in this mode.
    note: str = ''  #: A note on the mode; empty when none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapEvent(_Record):
    """One hook event of the agent: the Blackbox event ``kind`` it maps to ("" none), whether it is hooked and why not."""

    event: str = ""  #: The hook event's name in the agent's own words, such as PreToolUse.
    kind: str = ''  #: The Blackbox event it is read as, such as pre_tool; empty when it maps to none.
    hooked: bool = False  #: True when Blackbox hooks this event.
    why: str = ''  #: Why the event is not hooked; empty when it is.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapCoverage(_Record):
    """One OS × launch mode × protection layer: its ``status`` (in ``status_label`` the words the page shows), and for a tested row the run's ``result``, the agent's and the OS's versions, the date, the Blackbox it ran with and how; ``why`` says why a row is not covered."""

    os: str = ""  #: The operating system: macos, linux or windows.
    launch: str = ""  #: The launch mode this row covers, such as interactive or headless.
    layer: Literal["hooks", "sandbox", "os"] | str = ""  #: The protection layer: hooks (the agent's own hooks), sandbox (the agent sandbox) or os (OS-level).
    status: Literal["tested", "covered-untested", "not-covered"] | str = ""  #: tested (run on a real machine), covered-untested (automated tests only) or not-covered.
    status_label: str = ''  #: The status in the words the page shows; a tested row says how its run came out.
    result: Literal["", "pass", "partial", "fail"] | str = ''  #: For a tested row, how the run came out: pass, partial or fail; empty otherwise.
    agent_version: str = ''  #: For a tested row, the agent's version it ran with; empty when not recorded.
    os_version: str = ''  #: For a tested row, the operating system's version; empty when not recorded.
    date: str = ''  #: For a tested row, when it was run, as YYYY-MM-DD.
    blackbox: str = ''  #: For a tested row, the Blackbox version it ran with.
    how: str = ''  #: For a tested row, how the test was run.
    why: str = ''  #: For a row that is not covered, why not.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapInstalled(_Record):
    """The agent's program found on this machine and its version ("" when it gave none)."""

    path: str = ""  #: The path of the agent's program found on this machine.
    version: str = ''  #: The program's version; empty when it gave none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapEntry(_Record):
    """One coding agent of the map: its id and name, how it starts processes, the environment variable that moves its home, its profiles, how its sub-agents are tracked, what is not covered, its sources, scopes, launch modes, hook events and coverage rows, what is installed here (None: not found) and the "newer than tested" notice."""

    _NESTED: ClassVar[dict[str, type]] = {"profiles": AgentMapProfiles, "sources": AgentMapSource, "scopes": AgentMapScope, "launch_modes": AgentMapLaunch, "events": AgentMapEvent, "coverage": AgentMapCoverage, "installed": AgentMapInstalled}

    id: str = ""  #: The coding agent's id, such as claude-code.
    name: str = ''  #: The coding agent's name as a person reads it.
    processes: str = ''  #: How the agent starts processes, in a few sentences.
    home_env: str = ''  #: The environment variable that moves the agent's config home; empty when there is none.
    profiles: AgentMapProfiles = field(default_factory=AgentMapProfiles)  #: Where its profiles live on each operating system.
    sub_agents: str = ''  #: How its sub-agents are tracked, in words.
    not_covered: tuple[str, ...] = ()  #: What Blackbox does not cover for this agent, one sentence each.
    sources: tuple[AgentMapSource, ...] = ()  #: The vendor pages this entry was written from.
    scopes: tuple[AgentMapScope, ...] = ()  #: Every config scope of the agent.
    launch_modes: tuple[AgentMapLaunch, ...] = ()  #: Every way the agent can be started.
    events: tuple[AgentMapEvent, ...] = ()  #: Every hook event of the agent, hooked or not.
    coverage: tuple[AgentMapCoverage, ...] = ()  #: One row per operating system, launch mode and protection layer, with its status.
    installed: Optional[AgentMapInstalled] = None  #: The agent's program found on this machine; null when it was not found.
    version_notice: str = ''  #: A notice when the installed version is newer than every tested one, or when no test run recorded a version; empty otherwise.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMap(_Record):
    """The agents map (module doc): the registry's ``schema``, when its last test was recorded (``updated``) and with which Blackbox (``blackbox``), the engine running here (``engine_version``), the prompt-text statement, the layers' and statuses' words, and every agent in the registry's order."""

    _NESTED: ClassVar[dict[str, type]] = {"layers": AgentMapTerm, "statuses": AgentMapTerm, "agents": AgentMapEntry}

    schema: int = 0  #: The agents map's format version.
    updated: str = ''  #: When the map's latest test was recorded, as YYYY-MM-DD.
    blackbox: str = ''  #: The Blackbox version the map's latest test was recorded with (not necessarily the one running).
    engine_version: str = ''  #: The version of the Blackbox engine running here.
    prompt_text: str = ''  #: A sentence saying whether Blackbox records the text of prompts.
    layers: tuple[AgentMapTerm, ...] = ()  #: The protection layers and the words that explain each.
    statuses: tuple[AgentMapTerm, ...] = ()  #: The coverage statuses and the words that explain each.
    agents: tuple[AgentMapEntry, ...] = ()  #: Every coding agent in the map, in the map's order.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AgentMap", "AgentMapCoverage", "AgentMapEntry", "AgentMapEvent", "AgentMapInstalled", "AgentMapLaunch", "AgentMapProfiles", "AgentMapScope", "AgentMapSource", "AgentMapTerm"]
