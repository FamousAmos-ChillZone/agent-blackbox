"""The engine SDK's local_graph screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/local_graph_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping

from .._record import _Record


@dataclass(frozen=True)
class LocalThreat(_Record):
    """One threat a session met. ``identifier`` names the threat (two sessions' rows share it), ``occurrence`` this one meeting (32 hex digits; "" for a row written before occurrences existed, and for a Playground test, which the gated read does not read). ``found_in`` is where an injection was met (a closed word), ``decision`` what the hook decided (``block`` / ``flag``, "" for older rows), ``at`` when (seconds since the epoch). ``sandbox``: a Playground test, served only to the owner while sandbox mode is on."""

    identifier: str = ''  #: The threat's identifier; the same threat met in two sessions shares it.
    category: str = 'other'  #: The threat's category, such as dependency or injection; other when the log names none.
    severity: str = 'info'  #: The threat's severity: info, low, medium, high or critical; info when the log names none.
    title: str = ''  #: The threat's title as the dashboard shows it.
    source: str = ''  #: What found it, such as public (verified graph), community, custom (a local rule), secret, llm or heuristic.
    confirmed: bool = False  #: True when a verified rule found it, false for an unconfirmed (heuristic) finding.
    tool: str = ''  #: The agent tool the threat was met in; empty when none.
    at: float = 0.0  #: When it was met, in seconds since 1970.
    found_in: str = ''  #: Injections only: where it was met, such as in tool output; empty otherwise.
    decision: str = ''  #: What Blackbox did: block, flag, flag (local override) or too-late (meant to stop it, but its answer came too late); empty for older rows.
    occurrence: str = ''  #: The id of this one meeting (32 hex digits) for the gated details read; empty for old rows and tests.
    sandbox: bool = False  #: True when this is a Playground test, shown only to the owner while sandbox mode is on.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class LocalEvent(_Record):
    """One thing a session did, at ``at``. ``kind`` says which fields it fills: ``api`` its ``model`` and ``provider``; ``tool`` its ``tool``, ``tool_call_id``, ``result_status`` and ``duration_ms`` (0: not known); ``file`` its ``path``, ``mode`` and ``tool``; ``dependency`` its ``ecosystem``, ``package``, ``version`` and ``tool``; ``threat`` a threat met outside a tool call. ``threats`` are the threats this event met. Never the tool's command or input."""

    _NESTED: ClassVar[dict[str, type]] = {"threats": LocalThreat}

    kind: Literal["api", "tool", "file", "dependency", "threat"] | str = 'tool'  #: What the event is: api (a model request), tool (a tool call), file, dependency (an install) or threat.
    at: float = 0.0  #: When it happened, in seconds since 1970.
    tool: str = ''  #: The agent tool that did it (tool, file, dependency and threat events); empty otherwise.
    model: str = ''  #: Model requests only: the model asked; empty otherwise.
    provider: str = ''  #: Model requests only: the model provider; empty otherwise.
    tool_call_id: str = ''  #: Tool calls only: the agent's id for the call; empty otherwise.
    result_status: str = ''  #: Tool calls only: how the call ended, ok, error or blocked; empty while unknown.
    duration_ms: int = 0  #: Tool calls only: how long the call took, in milliseconds; 0 when not known.
    path: str = ''  #: File events only: the file the agent touched; empty otherwise.
    mode: str = ''  #: File events only: how the file was touched, such as read or write; empty otherwise.
    ecosystem: str = ''  #: Dependency events only: the package ecosystem, such as npm or PyPI; empty otherwise.
    package: str = ''  #: Dependency events only: the package installed; empty otherwise.
    version: str = ''  #: Dependency events only: the version installed; empty when not given.
    threats: tuple[LocalThreat, ...] = ()  #: The threats this event met; never the tool's command or input.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class LocalSession(_Record):
    """One agent session on this machine. ``id`` is the session's own id ("unattributed" for rows that name none), ``short_id`` its last six characters ("local" for none); ``start`` / ``end`` its first and last event (0: none), ``duration_ms`` between them; ``threat_count`` / ``max_severity`` / ``tool_count`` over its events, which are in time order. ``sandbox``: the Playground's tests (served only to the owner while sandbox mode is on)."""

    _NESTED: ClassVar[dict[str, type]] = {"events": LocalEvent}

    id: str = ''  #: The session's own id; unattributed for log rows that name no session.
    short_id: str = ''  #: The last six characters of the session's id; local when it has none.
    agent: str = ''  #: The agent that ran the session, such as hermes or claude-code.
    model: str = ''  #: The last model the session asked; empty when it made no model request.
    status: Literal["active", "completed", "interrupted", "ended"] | str = 'active'  #: Where the session stands: active, completed, interrupted (shut down or restarted) or ended.
    ended: bool = False  #: True when the log recorded the session's end.
    start: float = 0.0  #: When its first event happened, in seconds since 1970; 0 when it has none.
    end: float = 0.0  #: When its last event happened, in seconds since 1970; 0 when it has none.
    duration_ms: int = 0  #: The time between its first and last event, in milliseconds; 0 when not known.
    threat_count: int = 0  #: How many threats its events met (a count).
    max_severity: str = ''  #: The highest severity among its threats; empty when it met none.
    tool_count: int = 0  #: How many tool calls it made (a count).
    sandbox: bool = False  #: True for the Playground's tests, shown only to the owner while sandbox mode is on.
    events: tuple[LocalEvent, ...] = ()  #: What the session did, in time order.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class LocalGraph(_Record):
    """This machine's sessions, newest first (at most the number asked for, of each kind). ``session_count`` and ``threat_count`` are the REAL totals, never a Playground test; ``sandbox`` says the Playground's tests are among the sessions (the owner's read while sandbox mode is on)."""

    _NESTED: ClassVar[dict[str, type]] = {"sessions": LocalSession}

    sessions: tuple[LocalSession, ...] = ()  #: This machine's agent sessions, newest first, at most the number asked for (up to twice that in playground mode).
    session_count: int = 0  #: How many real sessions the logs hold in all, never counting Playground tests.
    threat_count: int = 0  #: How many threats the real sessions met in all, never counting Playground tests.
    sandbox: bool = False  #: True when the Playground's tests are among the sessions (the owner's read in sandbox mode).
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["LocalEvent", "LocalGraph", "LocalSession", "LocalThreat"]
