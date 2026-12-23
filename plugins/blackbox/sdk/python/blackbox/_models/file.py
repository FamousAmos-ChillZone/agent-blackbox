"""The engine SDK's file screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/file_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping

from .._record import _Record


@dataclass(frozen=True)
class ProtectedItem(_Record):
    """One protected item as the person wrote it: a file, a folder or (built in only) a pattern; whether it exists and how many times an agent was refused it lately. ``built_in``: protected from install by the engine's own list (not removable here); ``enforced``: such an item is refused, not only flagged, in Audit mode."""

    item: str = ""  #: The protected file, folder or pattern, written as the person or the built-in list wrote it.
    kind: Literal["file", "folder", "pattern"] | str = ""  #: "file", "folder", or "pattern" (a name pattern such as "*.pem", built-in items only).
    exists: bool = False  #: True when the item is on disk now (always true for a built-in item).
    hits: int = 0  #: How many of the latest refusals were for this item (always 0 for a built-in item).
    built_in: bool = False  #: True when Blackbox protects the item from install; such an item cannot be removed here.
    enforced: bool = False  #: True for every built-in item; built-in items are refused in Block mode and only flagged in Audit mode.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FileRefusal(_Record):
    """One refusal: when, what kind, the protected ``item`` and the ``path`` asked for, the ``route`` it was reached by, the agent, its tool and the decision, and the agent ``instance`` (and ``sub_agent``) it belongs to ("" unknown)."""

    at: float = 0.0  #: When the agent was refused, in seconds since 1970.
    kind: str = ""  #: What was caught: "file-hit", "folder-hit" or "protected-mention" (a prompt named a protected item).
    item: str = ""  #: The protected item the agent reached for, as the person wrote it.
    path: str = ""  #: The path the agent asked for; filled for every refusal except a prompt that only named the item.
    route: str = ''  #: How the item was reached, such as "read", "copy", "write", "mention" or "sandbox".
    agent: str = ''  #: The agent that was refused; empty when not known.
    tool: str = ''  #: The tool the agent called; empty when none.
    decision: str = ''  #: What Blackbox decided: "block" (refused) or "flag" (let through and marked).
    instance: str = ''  #: The running agent instance the refusal belongs to; empty when not known.
    sub_agent: str = ''  #: The sub-agent the refusal belongs to; empty when none or not known.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FileChange(_Record):
    """One change the system protection helper saw: a file ``created``, ``modified``, ``removed``, ``renamed`` or ``changed``, or an access the OS sandbox ``denied``; under which protected ``item`` or watched folder (``scope``). ``cursor`` orders changes: read on from the last one. ``program`` is "" when the OS can not say."""

    cursor: str = ""  #: The change's place in order, as text; pass the last one you read to read on from there.
    at: float = 0.0  #: When the change happened, in seconds since 1970.
    path: str = ""  #: The absolute path of the file that changed.
    kind: Literal["created", "modified", "removed", "renamed", "changed", "denied"] | str = ""  #: The change: "created", "modified", "removed", "renamed", "changed", or "denied" (the sandbox refused an access).
    item: str = ""  #: The protected item or watched folder the change falls under.
    scope: Literal["protected", "watched"] | str = ""  #: "protected" when it is inside a protected item, "watched" when it is inside a watched folder.
    program: str = ''  #: The program that made the change; empty when the system cannot say (only refusals name it).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxLayer(_Record):
    """One layer of the OS sandbox (Linux has several; macOS's one is not listed apart): enforced "yes" or "no", why."""

    layer: str = ""  #: The name of the sandbox layer, such as "files" or "privileges".
    enforced: Literal["yes", "no"] | str = ""  #: "yes" when the layer is in force on this machine, "no" when it is not.
    note: str = ''  #: What the layer does, or why it is not in force.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxLaunch(_Record):
    """One way of starting an agent, and whether the sandbox's launchers reach it (``how``: the startup file, or why not)."""

    launch: str = ""  #: A way of starting an agent, in words (such as a kind of terminal window).
    covered: bool = False  #: True when Blackbox's sandbox launchers come first on PATH for that way of starting.
    how: str = ''  #: The startup file that puts the launchers first, or why that way is not covered.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxAgent(_Record):
    """One coding agent: its commands, whether it is picked for the sandbox and its launchers are in place, and how it is protected (in the sandbox, only its shells, or hooks only), with the note that says why."""

    id: str = ""  #: The agent's id, such as "claude-code".
    name: str = ""  #: The agent's name as a person reads it.
    commands: tuple[str, ...] = ()  #: The commands that start the agent, which Blackbox's launchers stand in for.
    sandboxed: bool = False  #: True when the person picked this agent to run in the sandbox.
    launcher: bool = False  #: True when every launcher the agent needs is in place; false for an agent not picked, except Hermes, whose launchers are checked either way.
    protection: Literal["sandboxed", "shells", "hooks"] | str = 'hooks'  #: How the agent runs, in the words every screen shows: sandboxed (kernel-enforced), terminal tool sandboxed with execute_code on hooks only, or hooks only.
    protection_note: str = ''  #: A sentence saying why the agent has that protection.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxApp(_Record):
    """One GUI editor Blackbox can open inside the sandbox, and whether it is installed."""

    id: str = ""  #: The editor's id, such as "cursor" or "windsurf".
    name: str = ""  #: The editor's name as a person reads it.
    installed: bool = False  #: True when the editor is installed on this machine.
    note: str = ''  #: What the person should know before opening the editor inside the sandbox.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxStatus(_Record):
    """The OS sandbox: ``unavailable`` says why it can not run here ("" when it can); its layers, its profile's place, whether its launchers are first on PATH, the restart note, the agents, which ways of starting one it reaches, and the editors it can open."""

    _NESTED: ClassVar[dict[str, type]] = {"layers": SandboxLayer, "agents": SandboxAgent, "coverage": SandboxLaunch, "apps": SandboxApp}

    unavailable: str = ''  #: Why the sandbox cannot run on this machine; empty when it can.
    layers: tuple[SandboxLayer, ...] = ()  #: The sandbox's layers and whether each is in force (empty on systems with a single layer, such as macOS).
    profile: str = ''  #: The path of the sandbox's profile file; empty when it has not been written.
    on_path: bool = False  #: True when a shell startup file puts Blackbox's sandbox launchers first on PATH.
    restart_note: str = ''  #: A reminder that an agent already running keeps its old protection until it restarts.
    agents: tuple[SandboxAgent, ...] = ()  #: Every coding agent the sandbox knows and how each is protected.
    coverage: tuple[SandboxLaunch, ...] = ()  #: Each way of starting an agent and whether the sandbox's launchers reach it.
    apps: tuple[SandboxApp, ...] = ()  #: The graphical editors Blackbox can open inside the sandbox.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ProtectRequest(_Record):
    """One file or folder, written from ``~/`` or ``/`` (never the whole disk, the home folder or a system folder)."""

    path: str = ""  #: The file or folder to protect or stop protecting, starting with "~/" or "/".
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class OpenInSandbox(_Record):
    """A GUI editor to relaunch inside the sandbox: ``cursor`` or ``windsurf``."""

    app: str = ""  #: The editor to relaunch inside the sandbox: "cursor" or "windsurf".
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxOpened(_Record):
    """What File Shield says about the editor it opened."""

    message: str = ''  #: File Shield's sentence about the editor it opened.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["FileChange", "FileRefusal", "OpenInSandbox", "ProtectRequest", "ProtectedItem", "SandboxAgent", "SandboxApp", "SandboxLaunch", "SandboxLayer", "SandboxOpened", "SandboxStatus"]
