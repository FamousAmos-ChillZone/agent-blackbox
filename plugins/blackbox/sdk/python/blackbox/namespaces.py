"""The namespaces of a client: ``bb.findings``, ``bb.settings``, ``bb.permissions`` and the rest.

Usage::

    page = bb.findings.recent(limit=20)          # Page[Finding]: .items, .next_cursor
    change = bb.settings.update(mode="audit")    # Change: applied at once, or held for the person
    if not change.applied:
        change = change.wait(timeout=120)        # resends the same change once the person said yes

Each method is one v1 operation (``routes.ROUTES``) and returns the generated records. A change the
engine holds for the person comes back as a :class:`Change` with its :class:`~models.Approval`, never as
an error. The owner :class:`~client.Client` has every namespace; an :class:`~client.AgentClient` only the
self-scoped ones (the engine's connection rule): its own findings, its own asks, threat lookups.

Not here on purpose: the assistant and per-shield actions.
"""

from __future__ import annotations

from typing import Mapping, NamedTuple, Optional, Sequence
from urllib.parse import quote

from . import models
from .pages import POLL_SECONDS, Change, Page, _page
from .routes import ROUTES
from .transport import HELD

#: Each v1 operation's route by its id: the generated ``routes.ROUTES`` is the one place a method and path are written (S1).
_ROUTES = {route.operation: route for route in ROUTES}


def _one(ident: str) -> str:
    """An id as one path segment: "/", "?" and the rest encoded (an id never changes the path asked)."""
    return quote(str(ident), safe="")


class _Target(NamedTuple):   # where one call goes: the route's method, and its path with the id filled in
    method: str
    path: str


def _op(operation: str, ident: object = None) -> _Target:
    """The method and path of *operation* (``routes.ROUTES``; KeyError if unknown), its ``{id}`` filled with *ident* as
    one encoded segment (ValueError when the id is missing, or given to a route without one)."""
    route = _ROUTES[operation]
    if ("{id}" in route.path) != (ident is not None):
        raise ValueError(f"{operation} {'needs' if ident is None else 'takes no'} id")
    return _Target(route.method, route.path.replace("{id}", _one(ident)) if ident is not None else route.path)


def _query(**values: object) -> dict[str, str]:
    return {name: str(value) for name, value in values.items() if value is not None}


class _Namespace:
    def __init__(self, connection):
        self._c = connection

    def _send(self, target: _Target, **request: object):   # one request to *target* (``_op``)
        return self._c.request(target.method, target.path, **request)

    def _get(self, target: _Target, record: type, **query: object):
        return record.from_json(self._send(target, query=_query(**query)).body)

    def _list(self, target: _Target, record: type, **query: object) -> Page:
        """One page of the list at *target*; its ``iter_all`` asks the same list from each next cursor."""
        def fetch(cursor: str) -> Page:
            return self._list(target, record, **{**query, "cursor": cursor})
        return _page(self._send(target, query=_query(**query)), record, fetch)

    def _change(self, target: _Target, body: dict, record: type, *, many: bool = False) -> Change:
        answer = self._send(target, body=body)
        if answer.status == HELD:
            held = answer.body.get("approval") if isinstance(answer.body, dict) else None
            return Change(False, approval=models.Approval.from_json(held),
                          _ask=lambda ident: models.Approval.from_json(self._send(_op("approvals.get", ident)).body),
                          _resend=lambda: self._change(target, body, record, many=many))
        return Change(True, value=_page(answer, record) if many else record.from_json(answer.body),
                      replayed=answer.replayed)


class Findings(_Namespace):
    """What Blackbox found, newest first (an agent sees only its own)."""

    def recent(self, limit: int = 20, cursor: Optional[str] = None) -> Page[models.Finding]:
        return self._list(_op("findings.recent"), models.Finding, limit=limit, cursor=cursor)

    def occurrence(self, occurrence: str, *, conversation: bool = False) -> models.FindingConversation:
        """One finding occurrence (``Finding.occurrence``); *conversation*: the conversation around it too, while the
        person's switch allows this program (else ``ScopeRefused``). Owner only; every read is audited first."""
        return self._get(_op("findings.occurrence", occurrence), models.FindingConversation,
                         include="conversation" if conversation else None)

    def watch_suggestion(self, occurrence: str) -> models.WatchSuggestion:
        """A watch rule pre-filled from one stored finding (the host or package it names; ``suggested`` False when
        none). Owner only."""
        return self._get(_op("findings.watch", occurrence), models.WatchSuggestion)

    def get(self, finding_id: str) -> models.Finding:
        return self._get(_op("findings.get", finding_id), models.Finding)


class AgentPermissions(_Namespace):
    """An agent's own permissions and asks."""

    def list(self, agent: Optional[str] = None) -> Page[models.Permission]:
        return self._list(_op("permissions.list"), models.Permission, agent=agent)

    def requests(self) -> Page[models.Ask]:
        return self._list(_op("permissions.requests"), models.Ask)

    def request(self, capability: str, *, what: str = "", reason: str = "") -> models.Ask:
        """Ask the person for a permission this agent does not have."""
        answer = self._send(_op("permissions.request"), body={"capability": capability, "what": what, "reason": reason})
        return models.Ask.from_json(answer.body)


class Permissions(AgentPermissions):
    """Every agent's permissions: tightening applies at once, loosening waits for the person."""

    def set(self, capability: str, mode: str, *, agents: tuple[str, ...] = (),
            project: Optional[str] = None) -> Change[Page[models.Permission]]:
        body = {"capability": capability, "mode": mode, "agents": list(agents), "project": project}
        return self._change(_op("permissions.set"), body, models.Permission, many=True)

    def answer(self, ask_id: str, answer: str, *, project: bool = False) -> Change[models.Ask]:
        """Answer an agent's ask with one of its ``answers``: ``once``, ``agent`` (this agent type), ``all`` (every
        agent) or ``deny`` (``always`` still answers, as an older client's). *project*: keep an ``agent`` or ``all``
        allow to the ask's ``project_choice``. Every allow waits for the person; deny applies at once."""
        return self._change(_op("permissions.answer", ask_id), {"answer": answer, "project": project}, models.Ask)

    def held_back(self) -> Page[models.AskHeldBack]:
        """The permissions Blackbox stopped asking an agent about after several denials (one line each)."""
        return self._list(_op("permissions.held_back"), models.AskHeldBack)

    # -- the permissions card: everything it draws, and the changes it makes (each answers the card, or is held)

    def catalogue(self, *, agent: Optional[str] = None, project: Optional[str] = None) -> models.PermissionCatalogue:
        """Each permission explained where it is set, the exceptions, the agents waiting for a restart and the lists
        no setting relaxes — for every agent, or one agent and/or one project."""
        return self._get(_op("permissions.catalogue"), models.PermissionCatalogue, agent=agent, project=project)

    def clear(self, permission: str = "", *, agent: str = "", project: str = "", target: str = "",
              row: str = "") -> Change[models.PermissionCatalogue]:
        """Remove one rule (by its words, or an unreadable stored row by its ``row`` id); removing a block waits."""
        body = {"permission": permission, "agent": agent, "project": project, "target": target, "row": row}
        return self._change(_op("permissions.clear"), body, models.PermissionCatalogue)

    def clear_folder(self, path: str = "", *, agent: str = "", project: str = "",
                     row: str = "") -> Change[models.PermissionCatalogue]:
        body = {"path": path, "agent": agent, "project": project, "row": row}
        return self._change(_op("permissions.folders_clear"), body, models.PermissionCatalogue)

    def accept_open_place(self, path: str) -> Change[models.PermissionCatalogue]:
        """Accept a place this machine could not close to agents as open (that waits for the person)."""
        return self._change(_op("permissions.open_place_accept"), {"path": path}, models.PermissionCatalogue)

    def clear_open_place(self, path: str = "", *, row: str = "") -> Change[models.PermissionCatalogue]:
        return self._change(_op("permissions.open_place_clear"), {"path": path, "row": row},
                            models.PermissionCatalogue)

    def stop_for_restart(self, instance: str) -> Change[models.PermissionCatalogue]:
        """Stop a running agent that still has its old permissions, so it restarts with the new ones (the person
        confirms it)."""
        return self._change(_op("permissions.stop_for_restart"), {"instance": instance}, models.PermissionCatalogue)


class Threats(_Namespace):
    """The local threat graph."""

    def status(self) -> models.ThreatStatus:
        return self._get(_op("threats.status"), models.ThreatStatus)

    def lookup(self, value: str) -> models.ThreatMatch:
        """What the graph says about one exact value (a domain, an address, a package)."""
        return self._get(_op("threats.lookup"), models.ThreatMatch, value=value)


class OwnerThreats(Threats):
    def sync(self) -> models.Job:
        return models.Job.from_json(self._send(_op("threats.sync"), body={}).body)

    def accept_listing(self) -> Change[models.ListingAccepted]:
        """Accept that verified records the node listed before are gone; it waits for the person."""
        return self._change(_op("threats.accept_listing"), {}, models.ListingAccepted)

    def rule(self, identifier: str) -> models.ThreatRule:
        """What the verified graph says about one rule, by its identifier (a finding's rule id): ``NotFound`` when
        the graph does not list it."""
        return self._get(_op("threats.rule", identifier), models.ThreatRule)


class Settings(_Namespace):
    """The protection settings (sharing consent is not one of them)."""

    def get(self) -> models.Settings:
        return self._get(_op("settings.get"), models.Settings)

    def update(self, *, mode: Optional[str] = None, block_severity: Optional[str] = None,
               notifications: Optional[models.NotificationPolicy] = None,
               conversation_text: Optional[str] = None) -> Change[models.Settings]:
        """*conversation_text*: who may read the conversation text Blackbox keeps — "off", "this-dashboard" or "on"
        (24 hours). Each step up waits for the person."""
        body: dict[str, object] = {"mode": mode, "block_severity": block_severity, "conversation_text": conversation_text}
        if notifications is not None:
            body["notifications"] = {"enabled": notifications.enabled, "security": notifications.security,
                                     "lifecycle": notifications.lifecycle, "digest": notifications.digest}
        return self._change(_op("settings.update"), {k: v for k, v in body.items() if v is not None}, models.Settings)


class Agents(_Namespace):
    """The agents on this machine."""

    def list(self) -> Page[models.Agent]:
        return self._list(_op("agents.list"), models.Agent)

    def instances(self, state: str = "live", limit: int = 20, cursor: Optional[str] = None, *, wait: float = 0,
                  agent: str = "", project: str = "", since: float = 0, until: float = 0,
                  outcome: str = "", kind: str = "") -> Page[models.AgentInstance]:
        """The agent sessions running now (``state="live"``; pass the page's ``next_cursor`` back with ``wait`` seconds,
        at most 25, to wait for the next change) or ended (``"ended"``, newest first, a page at a time, narrowed by
        ``agent``, ``project``, ``since`` / ``until``, ``outcome`` (refused, too-late or stopped) and ``kind``: session,
        the default, or sub-agent). An agent's own client sees only its own instance."""
        return self._list(_op("agents.instances"), models.AgentInstance, state=state, limit=limit, cursor=cursor,
                          wait=wait or None, agent=agent or None, project=project or None, since=since or None,
                          until=until or None, outcome=outcome or None, kind=kind or None)

    def history_facets(self, kind: str = "session") -> models.AgentHistoryFacets:
        """The agents and project folders a history view of *kind* (session or sub-agent) offers to narrow by."""
        return self._get(_op("agents.history_facets"), models.AgentHistoryFacets, kind=kind)

    def instance(self, instance_id: str) -> models.AgentInstance:
        return self._get(_op("agents.instance", instance_id), models.AgentInstance)

    def actions(self, instance_id: str, limit: int = 50, cursor: Optional[str] = None) -> Page[models.AgentAction]:
        """An instance's timeline, oldest first, a page at a time; never a prompt's text."""
        return self._list(_op("agents.instance_actions", instance_id), models.AgentAction, limit=limit,
                          cursor=cursor)

    def profiles(self) -> Page[models.AgentProfile]:
        """Every config home of every agent: whether Blackbox's hooks are in it and what keeps them from running."""
        return self._list(_op("agents.profiles"), models.AgentProfile)

    def profile(self, agent: str, home: str, project: str = "") -> models.AgentProfileDetail:
        """What one profile (an agent and its config home, as ``profiles()`` lists it) runs under, from the real files."""
        return self._get(_op("agents.profile"), models.AgentProfileDetail, agent=agent, home=home,
                         project=project or None)

    def process(self, pid: int) -> models.AgentProcess:
        """One process: whose agent session it is, its program, its code signer and its sandbox."""
        return self._get(_op("agents.process", int(pid)), models.AgentProcess)

    def coverage(self) -> Page[models.AgentCoverage]:
        """Each coding agent kind: whether Blackbox's hooks are in it, and its processes running with no session."""
        return self._list(_op("agents.coverage"), models.AgentCoverage)

    def unprotected(self) -> Page[models.AgentUnprotectedRun]:
        """Each agent process running now with no Blackbox session: its agent, how it was started, its folder and why."""
        return self._list(_op("agents.unprotected"), models.AgentUnprotectedRun)

    def protect(self, agent_id: str, on: bool = True) -> Change[models.Agent]:
        return self._change(_op("agents.protect", agent_id), {"on": on}, models.Agent)

    def connected(self) -> Page[models.ConnectedAgent]:
        """The Connected agents strip: one card per protected agent, whether it is active and its findings."""
        return self._list(_op("agents.connected"), models.ConnectedAgent)

    def attach_coverage(self) -> models.AgentAttachCoverage:
        """Whether new agents are protected automatically, the agents not protected, and the recent automatic ones."""
        return self._get(_op("agents.attach_coverage"), models.AgentAttachCoverage)

    def protect_all(self) -> models.AgentProtectAll:
        """Protect every agent, now and later (never one the person switched off): how many, and every error. A half
        that failed is still an answer, not an exception: read ``errors``."""
        return models.AgentProtectAll.from_json(self._send(_op("agents.protect_all"), body={}).body)

    def rescan(self) -> models.Job:
        return models.Job.from_json(self._send(_op("agents.rescan"), body={}).body)

    def kept_prompt(self, instance_id: str, entry: str) -> models.KeptPrompt:
        """A prompt the person chose to keep, as one timeline entry (``AgentAction.entry_id``), while the person's
        conversation-text switch allows this program (else ``ScopeRefused``) and recording is on (else ``NotFound``)."""
        return self._get(_op("agents.kept_prompt", instance_id), models.KeptPrompt, entry=entry)

    def forget(self, agent_id: str) -> Change[models.Agent]:
        """Re-trust a developer's own agent (``custom:<name>``): the next use from your own program binds its name
        again. It waits for the person (``Change.wait``)."""
        return self._change(_op("agents.forget", agent_id), {}, models.Agent)


class FileShield(_Namespace):
    """File Shield: the files and folders protected from agents, its refusals and real-time changes, and the OS sandbox.
    Every call is the owner's. Protecting is at once; stopping protection waits for the person (``Change.wait``)."""

    def protected(self) -> Page[models.ProtectedItem]:
        return self._list(_op("shields.files.protected"), models.ProtectedItem)

    def protect(self, path: str) -> Change[Page[models.ProtectedItem]]:
        """Protect one more file or folder (from ``~/`` or ``/``); the change's value is the protected list."""
        return self._change(_op("shields.files.protect"), {"path": path}, models.ProtectedItem, many=True)

    def unprotect(self, path: str) -> Change[Page[models.ProtectedItem]]:
        """Stop protecting *path*: it turns protection down, so it waits for the person."""
        return self._change(_op("shields.files.unprotect"), {"path": path}, models.ProtectedItem,
                            many=True)

    def refusals(self, limit: int = 50) -> Page[models.FileRefusal]:
        return self._list(_op("shields.files.refusals"), models.FileRefusal, limit=limit)

    def changes(self, cursor: str = "") -> Page[models.FileChange]:
        """The real-time changes after *cursor*; read on from the page's ``next_cursor`` (also when it is empty)."""
        return self._list(_op("shields.files.changes"), models.FileChange, cursor=cursor or None)

    def sandbox(self) -> models.SandboxStatus:
        return self._get(_op("shields.files.sandbox"), models.SandboxStatus)

    def open_in_sandbox(self, app: str) -> Change[models.SandboxOpened]:
        """Relaunch GUI editor *app* (``cursor`` | ``windsurf``) inside the sandbox."""
        return self._change(_op("shields.files.open"), {"app": app}, models.SandboxOpened)


# WHY here, not at the top: each builds on _Namespace, Change and Page above.
from ._namespaces.approvals import Approvals
from ._namespaces.network import NetworkShield


class Shields(_Namespace):
    """Every shield's state."""

    def __init__(self, connection):
        super().__init__(connection)
        self.network = NetworkShield(connection)
        self.files = FileShield(connection)

    def list(self) -> Page[models.ShieldStatus]:
        return self._list(_op("shields.list"), models.ShieldStatus)

    def get(self, shield_id: str) -> models.ShieldStatus:
        return self._get(_op("shields.get", shield_id), models.ShieldStatus)

    def events(self, shield_id: str) -> Page[models.ShieldEvent]:
        """The shield's local events report, newest first (never the person's request in a list)."""
        return self._list(_op("shields.events", shield_id), models.ShieldEvent)

    def event(self, shield_id: str, event_id: str) -> models.ShieldEvent:
        """One event whole (the person's request and the story that quotes it) by its ``event_id``, while the
        person's conversation-text switch allows this program (else ``ScopeRefused``)."""
        return self._get(_op("shields.event", shield_id), models.ShieldEvent, event=event_id)

    def settings(self, shield_id: str) -> models.ShieldSettingsForm:
        """The shield's settings form (its fields, the engage switch first) and its saved values."""
        return self._get(_op("shields.settings", shield_id), models.ShieldSettingsForm)

    def update_settings(self, shield_id: str, *, enabled: Optional[bool] = None,
                        values: Optional[Mapping[str, Sequence[str]]] = None,
                        remove_unreadable: Optional[Mapping[str, Sequence[str]]] = None,
                        ) -> Change[models.ShieldSettingsForm]:
        """Switch the shield on or off and/or replace some fields' *values* (by key), or remove stored entries not in
        force (by key, their text). What is not named is kept; turning protection down waits for the person."""
        def pairs(found: Optional[Mapping[str, Sequence[str]]]) -> list:
            return [{"key": key, "values": list(each)} for key, each in (found or {}).items()]
        body: dict = {"values": pairs(values), "remove_unreadable": pairs(remove_unreadable)}
        if enabled is not None:
            body["enabled"] = enabled
        return self._change(_op("shields.update_settings", shield_id), body, models.ShieldSettingsForm)


class Protection(_Namespace):
    """The person's Stop: whether Blackbox is stopped, and stopping it (that waits for the person) or starting it."""

    def get(self) -> models.ProtectionState:
        return self._get(_op("protection.get"), models.ProtectionState)

    def set(self, *, stopped: bool) -> Change[models.ProtectionState]:
        return self._change(_op("protection.set"), {"stopped": bool(stopped)}, models.ProtectionState)


# WHY here, not at the top: they build on _Namespace and _op above (split out by the size alarm).
from ._namespaces.activity import Activity
from ._namespaces.jobs import MAX_JOB_POLL, Jobs
from ._namespaces.overview import Overview


__all__ = [
    "MAX_JOB_POLL", "POLL_SECONDS",
    "Activity", "AgentPermissions", "Agents", "Approvals", "Change", "Findings", "Jobs", "NetworkShield", "Overview", "OwnerThreats",
    "Page", "Permissions", "Protection", "Settings", "Shields", "Threats",
]
