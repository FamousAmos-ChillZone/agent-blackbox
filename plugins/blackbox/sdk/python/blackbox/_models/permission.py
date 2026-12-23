"""The engine SDK's permission screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/permission_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class AskHeldBack(_Record):
    """A permission Blackbox stopped asking an agent instance about after several denials (it refuses them until ``until``): one line for the person, never another question."""

    agent: str = ''  #: The agent whose requests Blackbox stopped asking about.
    instance: str = ''  #: The agent instance (one running copy of the agent) it stopped asking about.
    capability: str = ''  #: The permission Blackbox stopped asking about for that instance.
    asked: int = 0  #: How many targets the instance has asked for under this permission in all (a count).
    until: float = 0.0  #: When Blackbox starts asking again, in seconds since 1970; until then the requests are refused.
    text: str = ''  #: One line for the person saying what was held back, shown instead of more questions.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CataloguePermission(_Record):
    """One permission as the card sets it: what it unlocks, what the agent meets while it is blocked, what relaxing it can cost, its strict ``default``, the ``modes`` it may take and the ``mode`` in force for the scope; ``set_here`` when a rule for exactly that scope decides it (the card then offers the wider setting). ``applies`` "now" or "after restart", said in words in ``applies_line``. A permission that is not ``controllable`` yet says why in ``note``. ``ports``: it takes a list of ports (``local-ports``: the localhost ports still reachable while it is blocked, set with ``PermissionChange.ports``)."""

    id: str = ""  #: The permission's id, the name a rule uses for it.
    name: str = ""  #: The permission's name as the person reads it.
    unlocks: str = ''  #: What an agent can do when the permission is allowed.
    when_blocked: str = ''  #: What the agent meets while the permission is blocked.
    cost: str = ''  #: What allowing the permission can cost the person.
    default: Literal["block", "ask", "allow"] | str = 'block'  #: The strict mode the permission has when nobody set it: block, ask or allow.
    modes: tuple[str, ...] = ()  #: The modes this permission may take (block, ask, allow).
    mode: Literal["block", "ask", "allow"] | str = 'block'  #: The mode in force for the scope shown: block (refused), ask (the person answers) or allow.
    set_here: bool = False  #: True when a rule for exactly this scope decides the mode, so clearing it falls back to the wider setting.
    applies: Literal["now", "after restart"] | str = 'now'  #: When a change takes effect: now, or after restart (the agent must restart).
    applies_line: str = ''  #: When a change takes effect, said as a sentence.
    controllable: bool = True  #: False when the permission can not be set on this machine yet; note says why.
    note: str = ''  #: Why the permission is not controllable here; empty when it is.
    ports: bool = False  #: True when the permission takes a list of local ports that stay reachable while it is blocked.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PermissionRule(_Record):
    """One rule for an agent and/or a project ("" = every one); ``target`` and ``ports`` narrow some permissions."""

    permission: str = ""  #: The id of the permission the rule sets.
    mode: Literal["block", "ask", "allow"] | str = ""  #: What the rule sets: block (refused), ask (the person answers) or allow.
    agent: str = ''  #: The agent the rule is for; empty means every agent.
    project: str = ''  #: The project folder the rule is for; empty means every project.
    project_shown: str = ''  #: The project with any hidden characters written as their code; empty when it holds none.
    target: str = ''  #: The one host or item the rule is narrowed to, for permissions that take one; empty means all.
    ports: tuple[int, ...] = ()  #: The local ports still reachable while blocked, for the permission that takes ports; empty otherwise.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FolderRule(_Record):
    """A folder kept from agents in one scope: ``none`` (no read, no write) or ``read`` (read only)."""

    path: str = ""  #: The folder kept from agents.
    access: Literal["none", "read"] | str = ""  #: What agents may do there: none (no read, no write) or read (read only).
    agent: str = ''  #: The agent the rule is for; empty means every agent.
    project: str = ''  #: The project folder the rule is for; empty means every project.
    path_shown: str = ''  #: The path with any hidden characters written as their code; empty when it holds none.
    project_shown: str = ''  #: The project with any hidden characters written as their code; empty when it holds none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class UnreadRule(_Record):
    """A stored row that can not be read now, so it is not in force; ``id`` takes it out (``list`` says which)."""

    id: str = ""  #: The stored row's id; pass it as row to a clear to take the row out.
    list: Literal["permissions", "folders", "open_places"] | str = ""  #: Which stored list the row is in: permissions, folders or open_places.
    text: str = ''  #: The stored row as the person reads it.
    why: str = ''  #: What keeps the row from being read, so it is not in force.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class OpenPlace(_Record):
    """A place this machine can not close to agents (Linux): accepted open, or lately not closed (``refused``: the agent was then not started)."""

    path: str = ""  #: A place this machine can not close to agents (Linux).
    path_shown: str = ''  #: The path with any hidden characters written as their code; empty when it holds none.
    refused: bool = False  #: True when an agent was not started because this place could not be closed.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RestartNeeded(_Record):
    """A running agent that still has its old sandbox permissions: stopping it lets it restart with the new ones. ``pid``: its process, when the agent tracker knows it (None when not)."""

    instance: str = ""  #: The running agent instance that still has its old sandbox permissions.
    agent: str = ''  #: The agent's id.
    name: str = ''  #: The agent's name as the person reads it.
    note: str = ''  #: A sentence saying that stopping the agent lets it restart with the new permissions.
    pid: Optional[int] = None  #: The agent's process id, when the agent tracker knows it; null when not.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NamedRule(_Record):
    """One entry of a list no setting relaxes (always on, never allowed, not controllable, refused in every mode); ``permission``: the permission that lets an agent outside the sandbox through, when there is one."""

    name: str = ""  #: What the protection covers, as the person reads it.
    why: str = ''  #: Why no setting relaxes it, or why it can not be controlled.
    permission: str = ''  #: The permission that lets an agent outside the sandbox through, when there is one; empty otherwise.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ScopeAgent(_Record):
    """An agent a rule may name, and whether it runs in the sandbox."""

    id: str = ""  #: The agent's id, the name a rule uses for it.
    name: str = ''  #: The agent's name as the person reads it.
    sandboxed: bool = False  #: True when the agent runs inside the sandbox.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PermissionCatalogue(_Record):
    """The permissions card for one scope (``scope_words``: "every agent", or the agent and/or project it shows). ``hooks_only_note``: what applies to an agent outside the sandbox (only its hooks), as File Shield words it."""

    _NESTED: ClassVar[dict[str, type]] = {"permissions": CataloguePermission, "rules": PermissionRule, "folders": FolderRule, "unread": UnreadRule, "open_places": OpenPlace, "not_closed": OpenPlace, "restart_needed": RestartNeeded, "always_on": NamedRule, "always_blocked": NamedRule, "never": NamedRule, "not_controllable": NamedRule, "scope_agents": ScopeAgent}

    scope_agent: str = ''  #: The agent this view is for; empty means every agent.
    scope_project: str = ''  #: The project folder this view is for; empty means every project.
    scope_words: str = ''  #: The scope said in words, such as every AI agent, or an agent in a project folder.
    sandbox_unavailable: str = ''  #: Why agents can not be sandboxed on this machine; empty when they can.
    loosening_note: str = ''  #: A sentence saying loosening waits for the person's approval while tightening applies at once.
    permissions: tuple[CataloguePermission, ...] = ()  #: Every permission, with the mode in force for this scope.
    rules: tuple[PermissionRule, ...] = ()  #: The person's permission rules for agents and projects.
    folders: tuple[FolderRule, ...] = ()  #: The person's folder rules: folders kept from agents.
    unread: tuple[UnreadRule, ...] = ()  #: Stored rows that can not be read now, so they are not in force.
    open_places: tuple[OpenPlace, ...] = ()  #: Places the person accepted open: agents may start although this machine could not close them.
    not_closed: tuple[OpenPlace, ...] = ()  #: Places this machine lately could not close at an agent's start and the person has not accepted.
    restart_needed: tuple[RestartNeeded, ...] = ()  #: Running agents that still have their old permissions and must restart to get the new ones.
    always_on: tuple[NamedRule, ...] = ()  #: Self-protections no setting relaxes, such as changing Blackbox's own settings.
    always_blocked: tuple[NamedRule, ...] = ()  #: Actions refused in every mode, each with the permission that may let an outside agent through.
    never: tuple[NamedRule, ...] = ()  #: What no permission unlocks, such as Blackbox's own files; empty when agents can not be sandboxed here.
    not_controllable: tuple[NamedRule, ...] = ()  #: What the sandbox can not control on this machine, each with why.
    scope_agents: tuple[ScopeAgent, ...] = ()  #: Every agent a rule may name, and whether each runs in the sandbox.
    hooks_only_note: str = ''  #: What still applies to an agent outside the sandbox, which only its hooks reach.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PermissionClear(_Record):
    """Remove one rule — named by its words, or a stored row that can not be read by its ``row`` id. Removing a rule that blocks or asks is a loosening: it waits for the person."""

    permission: str = ''  #: The id of the permission whose rule to remove.
    agent: str = ''  #: The agent of the rule to remove; empty means the every-agent rule.
    project: str = ''  #: The project folder of the rule to remove; empty means the every-project rule.
    target: str = ''  #: The host or item of the rule to remove; empty for a rule with no target.
    row: str = ''  #: Instead of the fields above, the id of a stored row that can not be read; empty otherwise.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FolderSet(_Record):
    """Keep a folder from agents in one scope (``agent`` and/or ``project``; "" = every one): ``none`` (no read, no write) or ``read`` (read only). A new rule and a narrowing (read -> none) apply at once; a widening (none -> read) waits for the person."""

    path: str = ""  #: The folder to keep from agents.
    access: Literal["none", "read"] | str = ""  #: What agents may do there: none (no read, no write) or read (read only); widening waits for the person.
    agent: str = ''  #: The agent the rule is for; empty means every agent.
    project: str = ''  #: The project folder the rule is for; empty means every project.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FolderClear(_Record):
    """Remove one folder rule — by its path and scope, or a stored row that can not be read by its ``row`` id."""

    path: str = ''  #: The folder of the rule to remove.
    agent: str = ''  #: The agent of the rule to remove; empty means the every-agent rule.
    project: str = ''  #: The project folder of the rule to remove; empty means the every-project rule.
    row: str = ''  #: Instead of the fields above, the id of a stored row that can not be read; empty otherwise.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class OpenPlaceChange(_Record):
    """A place to accept open (agents may start with it although this machine could not close it), or to stop accepting; ``row`` names a stored row that can not be read."""

    path: str = ''  #: The place to accept open, or to stop accepting.
    row: str = ''  #: Instead of path, the id of a stored row that can not be read; empty otherwise.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentStop(_Record):
    """A running agent instance to stop so it restarts with its new permissions (the person confirms it)."""

    instance: str = ""  #: The running agent instance to stop so it restarts with its new permissions.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AgentStop", "AskHeldBack", "CataloguePermission", "FolderClear", "FolderRule", "FolderSet", "NamedRule", "OpenPlace", "OpenPlaceChange", "PermissionCatalogue", "PermissionClear", "PermissionRule", "RestartNeeded", "ScopeAgent", "UnreadRule"]
