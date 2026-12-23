"""The engine SDK's agent screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/agent_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class Agent(_Record):
    """An agent on this machine: whether it is installed and whether Blackbox protects it."""

    id: str = ""  #: The agent's stable id: its kind alone, its kind plus a hash of its folder, or custom:<name> for a custom agent.
    name: str = ''  #: The agent's name as a person reads it (Hermes, OpenClaw, or a custom agent's own name).
    installed: bool = False  #: True when the agent was found on this machine (a custom agent: while it is registered).
    protected: bool = False  #: True when Blackbox protects this agent now; always false for a custom agent.
    custom: bool = False  #: True for a developer's own agent registered by name rather than found on this machine.
    kind: str = ''  #: The agent's kind: hermes, openclaw, or custom for a developer's own agent.
    folder: str = ''  #: The agent's home or workspace folder; empty when none was found.
    reason: str = ''  #: When the agent is not installed, why, in plain words for the person; empty otherwise.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProtection(_Record):
    """Turn protection for one agent on or off (off waits for the person)."""

    on: bool = False  #: True to turn protection on (applies at once); false to turn it off (waits for the person's approval).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentAction(_Record):
    """One thing an instance did, as its timeline shows it: when, the hook event's ``kind``, the ``tool`` and a short redacted summary of ``what`` it did, Blackbox's ``verdict`` and, for a stop, the ``reason`` the agent was told. ``late``: it arrived after its instance had ended. ``entry_id``: the entry's one id. Never a prompt's text: a prompt the person chose to keep is read by its ``entry_id`` (``agents.kept_prompt``), behind the person's own switch."""

    at: float = 0.0  #: When Blackbox recorded the event, in seconds since 1970 (only a refusal by the operating system's protection carries its own time).
    kind: str = ''  #: The hook event: session_start, prompt, pre_tool, turn_end, stop, subagent_start and the like; post_tool only when it came too late or was refused.
    tool: str = ''  #: The tool the agent called; empty for an event that is not a tool call.
    what: str = ''  #: A short, redacted summary of what it did, such as a command's start or a file's path.
    verdict: Literal["", "allow", "flag", "block", "too-late"] | str = ''  #: Blackbox's verdict: allow, flag, block, too-late (decided to stop it, but it ran), or empty for no verdict.
    reason: str = ''  #: For a block, too-late or flag, what the agent was told or why it was flagged; empty otherwise.
    late: bool = False  #: True when the event arrived after its instance had already ended.
    entry_id: str = ''  #: This timeline entry's stable id, used to read a prompt the person chose to keep.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentInstance(_Record):
    """One agent session (``kind`` "session") or a sub-agent it started ("sub-agent", its session in ``parent``). ``status`` is live, waiting (for its person: ``waiting_for`` says for what) or ended (``ended``, ``end_reason``). ``protection`` is how it runs: in the OS sandbox, only its shells sandboxed, or with Blackbox's hooks only, said in words in ``protection_label``. The counts are its tool calls Blackbox judged, stopped, flagged, and decided to stop too late (they ran). ``root_note`` says when a program it started runs as root. ``type`` is a sub-agent's type (Explore, …) or an agent's --agent name; ``prompts`` how many prompts it was given; ``latest_action`` its newest timeline entry (``last_action`` the same as one summary line). ``cwd`` (its working folder) and ``profile`` (the config home it ran with, "" = the default) are the owner's only: "" for any other caller; so is ``pid``, its agent process (0 when it could not be found, and for any other caller). ``root``: a program it started runs as root now (false once it ended); ``events`` its hook events so far; ``waiting`` what it waits for (``idle``: the person's next message, ``permission``: an answer, ``attention``; "" once it ended), said in words in ``waiting_for``."""

    _NESTED: ClassVar[dict[str, type]] = {"latest_action": AgentAction}

    id: str = ""  #: The instance's id, <agent>:<16 hex> (a sub-agent adds /<12 hex>), used to ask for it again.
    agent: str = ""  #: The id of the agent it belongs to, such as claude-code.
    kind: Literal["session", "sub-agent"] | str = ""  #: What it is: session (an agent session) or sub-agent (one a session started).
    status: Literal["live", "waiting", "ended"] | str = ""  #: live (running), waiting (for its person; see waiting_for) or ended.
    started: float = 0.0  #: When Blackbox received the instance's first hook event, in seconds since 1970.
    last: float = 0.0  #: When its latest hook event arrived, in seconds since 1970.
    ended: Optional[float] = None  #: When it ended, in seconds since 1970; null while it is still running.
    end_reason: str = ''  #: Why it ended: the agent's own word, or finished, ended, session-ended, process-exit or quiet.
    parent: str = ''  #: For a sub-agent, the id of the session that started it; empty for a session.
    sub_agents: tuple[str, ...] = ()  #: The ids of the sub-agents this instance started, oldest first.
    project: str = ''  #: The name of the project folder it worked in (the name only, never the full path).
    task: str = ''  #: A sub-agent's task title from the call that started it, redacted; never its prompt.
    model: str = ''  #: The model it ran with, when its hooks or command line said; empty when not known.
    launch: str = ''  #: How it was started: interactive, headless, sdk, ide, background, maintenance, sub-agent or unknown.
    protection: Literal["sandboxed", "shells", "hooks"] | str = 'hooks'  #: How it runs: sandboxed (in the OS sandbox), shells (only its shells sandboxed) or hooks (hooks only).
    protection_label: str = ''  #: The protection said in words for the person.
    waiting_for: str = ''  #: What it waits for, in words for the person; empty when it is not waiting.
    checked: int = 0  #: How many of its tool calls Blackbox judged.
    refused: int = 0  #: How many of its actions Blackbox stopped in time.
    flagged: int = 0  #: How many of its actions Blackbox flagged.
    too_late: int = 0  #: How many actions Blackbox decided to stop but whose answer came too late, so they ran.
    last_action: str = ''  #: Its newest timeline entry as one summary line (the tool and what it did).
    root_note: str = ''  #: A warning when a program it started runs, or just ran, as root; empty otherwise.
    type: str = ''  #: A sub-agent's type (such as Explore), or the agent name an agent was started with; empty when none.
    prompts: int = 0  #: How many prompts it was given.
    latest_action: Optional[AgentAction] = None  #: Its newest timeline entry; null when it has none yet.
    cwd: str = ''  #: Its working folder's full path; only for the machine's owner, empty for any other caller.
    profile: str = ''  #: The config home it ran with (empty means the default); only for the owner, empty for other callers.
    agent_name: str = ''  #: The agent product's name as a person reads it, such as Claude Code or Hermes.
    pid: int = 0  #: Its agent process id; 0 when it could not be found, and for any caller other than the owner.
    root: bool = False  #: True when a program it started is running as root right now; false once it has ended.
    events: int = 0  #: How many hook events it has sent so far.
    waiting: Literal["", "idle", "permission", "attention"] | str = ''  #: What it waits for: idle (the person's next message), permission (an answer), attention, or empty.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentHookSession(_Record):
    """One recent session of a coding agent, as its hooks reported it (``agent_hooks.AgentRow.sessions``): its hashed ``id``, when it was ``first`` and ``last`` seen, its hook ``events``, ``tools`` judged, ``blocked`` and ``too_late`` actions, its project ``folder``'s name, whether it ``ended``, and whether it ran in File Shield's sandbox."""

    id: str = ""  #: The session's hashed id (never the agent's own session id).
    first: float = 0.0  #: When its first hook event arrived, in seconds since 1970.
    last: float = 0.0  #: When its latest hook event arrived, in seconds since 1970.
    events: int = 0  #: How many hook events it sent.
    tools: int = 0  #: How many of its tool calls Blackbox judged.
    blocked: int = 0  #: How many of its actions Blackbox blocked.
    too_late: int = 0  #: How many actions Blackbox decided to stop but whose answer came too late, so they ran.
    folder: str = ''  #: The name of the project folder it worked in; empty when not known.
    ended: bool = False  #: True when the session has ended.
    sandboxed: bool = False  #: True when it was seen running inside File Shield's OS sandbox.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentCoverage(_Record):
    """One coding agent kind (``agent``, its ``name``): whether Blackbox's hooks are in its config (``state``, said in ``detail``), its last hook event and how many it sent, and how many of its processes run now with no Blackbox session (``unprotected_runs``). ``config`` is its hook config file, ``sessions`` its recent sessions (newest first, at most 20), ``trust_note`` the step the agent asks its person for before hooks run ("" when none), and ``sandboxed`` whether File Shield's sandbox still starts it (a switch of its own, beside the hooks)."""

    _NESTED: ClassVar[dict[str, type]] = {"sessions": AgentHookSession}

    agent: str = ""  #: The coding agent's id, such as claude-code.
    name: str = ''  #: The coding agent's name as a person reads it.
    state: str = ''  #: Whether its hooks work: connected, hooked, trust-required, degraded, available (found here, hooks not installed) or off.
    detail: str = ''  #: The state explained in a sentence for the person.
    last_event: Optional[float] = None  #: When its latest hook event arrived, in seconds since 1970; null when none has arrived.
    events: int = 0  #: How many hook events it has sent in total.
    unprotected_runs: int = 0  #: How many of its processes are running now with no Blackbox session.
    config: str = ''  #: The path of the config file its hooks go in.
    sessions: tuple[AgentHookSession, ...] = ()  #: Its recent sessions as its hooks reported them, newest first, at most 20.
    trust_note: str = ''  #: The step the agent asks its person to take before hooks run; empty when there is none.
    sandboxed: bool = False  #: True when File Shield's sandbox still starts this agent (a switch separate from the hooks).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentHooksChanged(_Record):
    """What turning a coding agent's hooks on or off did (``agents.set_hooks``): the ``agent``, whether its hooks are now ``enabled``, the config file written (``target``), a ``note`` (an install's words, or the trust step the agent still asks for) and whether that trust step is still needed (``trust_required``: hooks written are not hooks run)."""

    agent: str = ""  #: The coding agent's id.
    enabled: bool = False  #: True when its hooks are now on; false when they were removed.
    target: str = ''  #: The path of the config file that was written.
    note: str = ''  #: An installer message, or the trust step the agent still asks for; empty when none.
    trust_required: bool = False  #: True when the agent still asks its person to trust the hooks before they run.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProblem(_Record):
    """What keeps Blackbox's hooks from running in one agent home: its ``kind`` (hooks-off, managed-only, hooks-missing, hook-invalid, unreadable), the ``file`` it is in, in words (``detail``), and whether Blackbox can fix it."""

    kind: str = ""  #: What is wrong: hooks-off, managed-only, hooks-missing, hook-invalid or unreadable.
    file: str = ''  #: The path of the file the problem is in.
    detail: str = ''  #: The problem explained in words for the person.
    fixable: bool = False  #: True when Blackbox can fix it itself.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProfile(_Record):
    """One config home of one agent (the owner's: it names folders): its hook config, whether it is the agent's default home, whether Blackbox's hooks are in it, and what keeps them from running there."""

    _NESTED: ClassVar[dict[str, type]] = {"problems": AgentProblem}

    agent: str = ""  #: The agent's id, such as claude-code.
    home: str = ""  #: The path of the config home folder.
    config: str = ''  #: The path of the hook config file (or folder) in this home.
    default: bool = True  #: True when this is the agent's default config home; false for a moved one.
    hooked: bool = False  #: True when Blackbox's hooks are in this home's config.
    problems: tuple[AgentProblem, ...] = ()  #: What keeps Blackbox's hooks from running in this home; empty when nothing does.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProcess(_Record):
    """One process (the owner's): whose it is — the ``agent``, its ``instance`` and ``sub_agent``, the agent process ``agent_pid`` and its project ``folder`` — and what it is: its program ``path``, its code signer (``signer_kind``, ``signer``, ``team``; ``verified`` None when it could not be checked; ``notarised``), whether the kernel runs it in a sandbox and whether its program asks for App Sandbox (None: could not tell)."""

    pid: int = 0  #: The process id asked about.
    found: bool = False  #: True when the process was found running or belongs to a known agent session.
    agent: str = ''  #: The id of the agent it belongs to; empty when it belongs to none.
    instance: str = ''  #: The id of the agent session it belongs to; empty when none.
    sub_agent: str = ''  #: The id of the sub-agent it belongs to; empty when none or not known.
    agent_pid: int = 0  #: The process id of the agent it belongs to; 0 when not known.
    folder: str = ''  #: The name of the project folder of the session it belongs to; empty when none.
    path: str = ''  #: The program file the process runs, as the kernel reports it; empty when gone or unreadable.
    signer_kind: str = ''  #: Who signed the program: apple, app_store, developer_id, development, adhoc, unsigned, invalid, script or unknown.
    signer: str = ''  #: The signer's name as the signature gives it; empty when none.
    team: str = ''  #: The signer's team id; empty when none.
    verified: Optional[bool] = None  #: True when the signature verified, false when it did not; null when it could not be checked.
    notarised: bool = False  #: True when the program carries a notarisation ticket.
    sandboxed: Optional[bool] = None  #: True when the kernel runs the process in a sandbox; null when that could not be asked.
    app_sandbox: Optional[bool] = None  #: True when the program asks for App Sandbox; null when that could not be read.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentFacet(_Record):
    """One agent a history view can be narrowed to: its id and its display name."""

    id: str = ""  #: The agent's id, used as a history filter.
    name: str = ''  #: The agent's name as a person reads it.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentHistoryFacets(_Record):
    """What a history view offers to narrow by (``agents.history_facets``): the agents and the project folder names among every ended instance of one kind."""

    _NESTED: ClassVar[dict[str, type]] = {"agents": AgentFacet}

    agents: tuple[AgentFacet, ...] = ()  #: The agents found among the ended instances, which a history view can be narrowed to.
    projects: tuple[str, ...] = ()  #: The project folder names found among the ended instances, sorted.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentInstructionFile(_Record):
    """One instruction file in effect for a profile (CLAUDE.md, AGENTS.md, a rules file): where (``scope``: user, project, above the project, rules), how big, when changed, and its ``text`` through Blackbox's redactor ("" when larger than the reader's bound or unreadable; ``truncated`` then says so)."""

    path: str = ""  #: The instruction file's full path.
    scope: str = ''  #: Where it applies: user, project, above the project, or rules.
    size: int = 0  #: The file's size, in bytes.
    modified: float = 0.0  #: When the file last changed, in seconds since 1970.
    text: str = ''  #: The file's text with secrets redacted; empty when too large or unreadable (see truncated).
    truncated: bool = False  #: True when the text was left out because the file was too large or could not be read.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentScopeSettings(_Record):
    """One settings file of a profile (``scope`` user or project): its permission mode, allowed and denied tools, the NAMES of its environment overrides, its model, the hooks in it (Blackbox's and others; ``hooks_off``: all hooks switched off), the settings that skip the person's permission prompts and why Blackbox's hooks would not run as written (``unloadable``)."""

    path: str = ""  #: The settings file's full path.
    scope: str = ''  #: Whose settings these are: user or project.
    permission_mode: str = ''  #: The permission mode the file sets; empty when it sets none.
    allowed: tuple[str, ...] = ()  #: The tools the file allows without asking.
    denied: tuple[str, ...] = ()  #: The tools the file denies.
    env_names: tuple[str, ...] = ()  #: The names of the environment variables the file sets (never their values).
    model: str = ''  #: The model the file sets; empty when it sets none.
    blackbox_hooks: int = 0  #: How many of Blackbox's hooks the file holds.
    other_hooks: int = 0  #: How many other hooks the file holds.
    hooks_off: bool = False  #: True when the file switches every hook off.
    skips_prompts: tuple[str, ...] = ()  #: The settings in the file that skip the person's permission prompts.
    unloadable: tuple[str, ...] = ()  #: Why the agent would not run Blackbox's hooks as written in this file; empty when it would.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMcpServer(_Record):
    """One MCP server a profile configures: its name, the file that configures it and how it starts (its command line or URL, redacted)."""

    name: str = ""  #: The MCP server's name.
    source: str = ''  #: The path of the file that configures it.
    launch: str = ''  #: How it starts: its command line or URL, redacted.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProfileDetail(_Record):
    """What one agent profile (an ``agent`` and its config ``home``, optionally for a ``project`` one of its sessions ran in) actually runs under, read from the real files (the owner's): the ``program``, its ``version`` and code signer (``signature`` in a sentence; ``signer_kind``, ``signer``, ``team``, ``verified`` — None: could not check — and ``notarised``; ``signature_pending``: being checked, ask again), where its sessions are kept (the path only), the flags of its running processes that skip prompts, its instruction files, settings, MCP servers, sub-agent and skill definitions, and the risks those facts make, in sentences."""

    _NESTED: ClassVar[dict[str, type]] = {"instructions": AgentInstructionFile, "settings": AgentScopeSettings, "mcp_servers": AgentMcpServer}

    agent: str = ""  #: The agent's id, such as claude-code.
    name: str = ''  #: The agent's name as a person reads it.
    home: str = ''  #: The path of the config home folder.
    project: str = ''  #: The project folder read with it, when one of its sessions ran there; empty otherwise.
    program: str = ''  #: The path of the agent's program found on this machine; empty when none was found.
    version: str = ''  #: The program's version; empty when not known.
    signature: str = ''  #: Who signed the program, in one sentence for the person.
    signer_kind: str = ''  #: Who signed the program: apple, app_store, developer_id, development, adhoc, unsigned, invalid, script or unknown.
    signer: str = ''  #: The signer's name as the signature gives it; empty when none.
    team: str = ''  #: The signer's team id; empty when none.
    verified: Optional[bool] = None  #: True when the signature verified, false when it did not; null when it could not be checked.
    notarised: bool = False  #: True when the program carries a notarisation ticket.
    signature_pending: bool = False  #: True while the signature is still being checked; ask again for the result.
    sessions_path: str = ''  #: Where this home keeps its sessions (the path only; no session is ever opened).
    sessions_exist: bool = False  #: True when that sessions folder exists yet.
    running_flags: tuple[str, ...] = ()  #: The flags of its running processes in this home that skip the person's permission prompts.
    instructions: tuple[AgentInstructionFile, ...] = ()  #: The instruction files in effect (such as CLAUDE.md or AGENTS.md), with their redacted text.
    settings: tuple[AgentScopeSettings, ...] = ()  #: Its settings files, per scope.
    mcp_servers: tuple[AgentMcpServer, ...] = ()  #: The MCP servers it configures.
    definitions: tuple[str, ...] = ()  #: The paths of its sub-agent, skill and command definitions.
    risks: tuple[str, ...] = ()  #: The risks these facts make, one sentence each for the person.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AttachedAgent(_Record):
    """One Hermes or OpenClaw agent as the coverage bar names it: its ``kind``, its folder (``target``) and a ``label`` for people ("Hermes · coder", "OpenClaw"); ``seq`` and ``at``: for one the sweep protected by itself, its place in that list (rising by one each time) and when (0 otherwise)."""

    kind: str = ""  #: The agent's kind: hermes or openclaw.
    target: str = ''  #: The agent's home or workspace folder.
    label: str = ''  #: A name for people, such as Hermes · coder or OpenClaw.
    seq: int = 0  #: For an agent protected automatically, its place in that list (rising by one each time); 0 otherwise.
    at: float = 0.0  #: For an agent protected automatically, when, in seconds since 1970; 0 otherwise.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentAttachCoverage(_Record):
    """The coverage bar (the owner's): whether new agents are protected automatically (``auto_attach``; None while the settings are not read yet, never "off"), each agent Blackbox does not protect that the person did not switch off, and the recent automatic protections, newest last."""

    _NESTED: ClassVar[dict[str, type]] = {"unprotected": AttachedAgent, "recent": AttachedAgent}

    auto_attach: Optional[bool] = None  #: True when new agents are protected automatically; null while the settings are not read yet.
    unprotected: tuple[AttachedAgent, ...] = ()  #: Each agent found that Blackbox does not protect and the person did not switch off.
    recent: tuple[AttachedAgent, ...] = ()  #: The agents protected automatically lately, newest last.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProtectAll(_Record):
    """What "protect every agent, now and later" did: how many agents it protected, and every error (empty: all done)."""

    protected: int = 0  #: How many agents this protected.
    errors: tuple[str, ...] = ()  #: One message per agent that could not be protected; empty when all were.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ConnectedAgent(_Record):
    """One card of the agents screen's Connected agents strip (the owner's): the agent's ``kind``, its ``folder`` and a ``label`` ("" for a local agent with no protected folder), whether it is ``active`` now, how many ``findings`` it has, whether it is ``local``, and whether it is the Hermes home Blackbox runs in (``blackbox_host``) or the one the dashboard manages. Never the node's wallet address or community counts."""

    kind: str = ""  #: The agent's kind, such as hermes or openclaw.
    folder: str = ''  #: The agent's protected home or workspace folder; empty when it has none.
    label: str = ''  #: The folder's name, as the card shows it; empty for a local agent with no protected folder.
    active: bool = False  #: True when Blackbox's local logs hold any activity or finding from this agent (no time limit), or its own backend runs now.
    findings: int = 0  #: How many rows the local findings log holds for this agent, counted over its newest 50,000 rows.
    local: bool = False  #: True when the agent runs on this machine.
    blackbox_host: bool = False  #: True for the Hermes home Blackbox itself is loaded in.
    dashboard_managed: bool = False  #: True for the Hermes profile the dashboard runs and manages.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentUnprotectedRun(_Record):
    """One agent process running now with no Blackbox session (the owner's): its ``pid``, ``agent`` and product ``name``, how it was started (``launch``), its config home (``profile``), when it ``started``, its working ``folder``, and why it counts as unprotected (``reason``, plain words)."""

    pid: int = 0  #: The agent process's id.
    agent: str = ""  #: The agent's id, such as claude-code.
    name: str = ''  #: The agent product's name as a person reads it.
    launch: str = ''  #: How it was started, such as interactive, headless, sdk or ide; unknown when it could not be told.
    profile: str = ''  #: The moved config home found in its environment; empty for the default one.
    started: float = 0.0  #: When the process started, in seconds since 1970.
    folder: str = ''  #: The folder it works in; empty when it could not be read.
    reason: str = ''  #: Why it counts as unprotected, in plain words.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ExportedInstance(_Record):
    """One instance of the person's agent history export (``settings.export_history``): the instance as the owner sees it and its timeline, oldest first (at most 500 entries, as the dashboard's export holds). Never a prompt's text: a kept prompt is read by its entry's ``entry_id`` (``agents.kept_prompt``), behind the person's own switch."""

    _NESTED: ClassVar[dict[str, type]] = {"instance": AgentInstance, "actions": AgentAction}

    instance: AgentInstance = field(default_factory=AgentInstance)  #: The instance as the machine's owner sees it.
    actions: tuple[AgentAction, ...] = ()  #: Its timeline, oldest first, at most 500 entries; never a prompt's text.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["Agent", "AgentAction", "AgentAttachCoverage", "AgentCoverage", "AgentFacet", "AgentHistoryFacets", "AgentHookSession", "AgentHooksChanged", "AgentInstance", "AgentInstructionFile", "AgentMcpServer", "AgentProblem", "AgentProcess", "AgentProfile", "AgentProfileDetail", "AgentProtectAll", "AgentProtection", "AgentScopeSettings", "AgentUnprotectedRun", "AttachedAgent", "ConnectedAgent", "ExportedInstance"]
