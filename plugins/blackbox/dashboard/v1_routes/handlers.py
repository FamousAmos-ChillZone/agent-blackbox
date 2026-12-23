"""What each served v1 operation does: parse, call the Engine, answer a record (design §6: a handler only parses,
calls ``engine`` and answers — the I3 rule). The operations not here answer 501 until they are served.

Usage::

    HANDLERS["check.run"](call)   # -> a JSON response
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from ... import engine
from . import answers, limits
from .scope import AGENT, OWNER, Caller

logger = logging.getLogger(__name__)
#: The largest body read (a tool call's arguments can be a long command or a file being written).
MAX_BODY_BYTES = 16 * 1024 * 1024
#: The longest value a threat lookup takes (``ruleset.lookup_value`` reads no more).
MAX_VALUE_CHARS = 2048
#: How long after the app was built (``v1_routes.register``) a missing port still means "starting". WHY 60: a
#: dashboard (re)start takes 5-15 s, longer on a 2-CPU machine while the node syncs, and the installer waits 60 s for
#: it before calling it broken (``setup/blackbox-install.sh`` ``BLACKBOX_DASHBOARD_ANSWER_WAIT_SECONDS``, LES-011).
#: Past it the post-bind publish (``v1_routes.publish``) failed or never ran, and waiting will not help.
START_WINDOW_SECONDS = 60.0
#: The clock the start window is measured on (tests replace it; never the wall clock, which can be set back).
monotonic = time.monotonic


@dataclass(frozen=True)
class Call:
    """One request as a handler sees it."""

    request: Any
    caller: Caller
    front: engine.Engine
    change_token: str
    instance_id: str
    ident: str
    query: Mapping[str, str]
    body: bytes
    #: When the app was built, on :data:`monotonic` (``app.state.engine_started``).
    started: float = 0.0


def _health(call: Call) -> Any:
    if call.query.get("nonce") and not call.front.port:
        # WHY: before the post-bind publish (v1_routes.publish) the engine has no bound port to sign for; a proof for
        # port 0 reads to the client as an engine that can not prove itself. Within the start window it is only
        # starting; past it the publish failed, and "retry" would be answered forever.
        if monotonic() - call.started <= START_WINDOW_SECONDS:
            return answers.starting(call.request, "the engine has not taken its port yet")
        return answers.error(call.request, 503, "engine_unavailable",
                             f"the engine never published its port ({int(START_WINDOW_SECONDS)} s after it started)")
    health = call.front.health(instance_id=call.instance_id, key=call.change_token, nonce=call.query.get("nonce", ""))
    return answers.ok(health)


def _check(call: Call) -> Any:
    if len(call.body) > MAX_BODY_BYTES:
        return answers.error(call.request, 413, "too_large", "the call is larger than the engine reads")
    try:
        data = json.loads(call.body or b"{}")
        request = engine.models.CheckRequest(tool=str(data["tool"]), args=dict(data.get("args") or {}),
                                             cwd=str(data.get("cwd") or ""),
                                             agent=None if data.get("agent") is None else str(data["agent"]))
    except (ValueError, KeyError, TypeError, AttributeError):
        return answers.error(call.request, 400, "invalid_request", "a check names a tool and its arguments", param="tool")
    caller = call.caller
    label = engine.custom_agents.decide(request.agent, scope=caller.scope, program=caller.program,
                                        signer=caller.signer, pid=caller.pid, agent=caller.agent,
                                        verified=caller.verified)   # P7: a name binds to its program
    if label.refusal:   # a malformed label names the field; a refused caller is no field's fault
        return answers.error(call.request, *label.refusal, param="agent" if label.refusal[1] == "invalid_request" else "")
    try:
        return answers.ok(call.front.check(request, agent=label.agent, owner_view=caller.scope == OWNER))
    except Exception:   # Blackbox itself is broken: answer 503, the asker's fail-open policy decides (design §4.8)
        logger.exception("blackbox: the engine could not judge a v1 check")
        return answers.error(call.request, 503, "engine_unavailable", "the engine could not judge this call")


def _own_agent(call: Call) -> Any:
    return call.caller.agent if call.caller.scope == AGENT else None


def own_instance(call: Call) -> str:
    """The agent instance the connection resolves to ("" for the owner, and when it can not be told): an agent reads
    only its own instance's findings and events (security review U1)."""
    from ... import agent_hooks
    return agent_hooks.instance_of(call.caller.agent, call.caller.pid) if call.caller.scope == AGENT else ""


def _findings_recent(call: Call) -> Any:
    try:
        limit = int(call.query.get("limit") or 20)
    except ValueError:
        return answers.error(call.request, 400, "invalid_request", "limit is a number", param="limit")
    found = call.front.findings_recent(limit=limit, cursor=call.query.get("cursor"), agent=_own_agent(call),
                                       instance=own_instance(call))
    return answers.page(found.items, found.next_cursor, total=found.total)


def _activity_recent(call: Call) -> Any:
    try:
        limit = int(call.query.get("limit") or 20)
    except ValueError:
        return answers.error(call.request, 400, "invalid_request", "limit is a number", param="limit")
    found = call.front.activity_recent(limit=limit, cursor=call.query.get("cursor"))
    return answers.page(found.items, found.next_cursor, total=found.total)


def _overview(call: Call) -> Any:
    try:
        return answers.ok(call.front.overview())
    except engine.HealthNotServed as missing:   # could not tell is said so, never an empty health list
        return answers.error(call.request, 503, "engine_unavailable", str(missing))


def _findings_get(call: Call) -> Any:
    finding = call.front.finding(call.ident, agent=_own_agent(call), instance=own_instance(call))
    return answers.ok(finding) if finding else answers.error(call.request, 404, "not_found", "no such finding")


def _events(call: Call) -> Any:
    try:
        wait = max(0.0, float(call.query.get("wait") or 0))
    except ValueError:
        return answers.error(call.request, 400, "invalid_request", "wait is a number of seconds", param="wait")
    kinds = tuple(kind for kind in (call.query.get("kinds") or "").split(",") if kind)
    found = call.front.events_after(cursor=call.query.get("cursor") or "", kinds=kinds, wait=wait,
                                    agent=_own_agent(call), instance=own_instance(call))
    return answers.page(found.items, found.next_cursor)


def _threat_lookup(call: Call) -> Any:
    if call.caller.scope == AGENT:
        wait = limits.lookup_wait(call.caller.agent)
        if wait:   # S6 (R1): an agent asks about what it meets, it never sweeps the graph
            response = answers.error(call.request, 429, "rate_limited", f"too many lookups; try again in {wait} s")
            response.headers["Retry-After"] = str(wait)
            return response
    value = call.query.get("value") or ""
    if not value.strip() or len(value) > MAX_VALUE_CHARS:
        return answers.error(call.request, 400, "invalid_request", f"value is one exact value, 1 to {MAX_VALUE_CHARS} characters",
                             param="value")
    try:
        return answers.ok(call.front.threat_lookup(value))
    except LookupError:   # could not tell is said so, never answered as clean (LES-PENDING-6de9d4)
        return answers.error(call.request, 503, "graph_unavailable", "the threat graph could not be asked about this value")


def _threat_rule(call: Call) -> Any:
    if len(call.ident) > engine.threat_rules.MAX_RULE_ID_CHARS:
        return answers.error(call.request, 400, "invalid_request",
                             f"a rule's identifier is at most {engine.threat_rules.MAX_RULE_ID_CHARS} characters", param="id")
    try:
        found = call.front.threat_rule(call.ident)
    except LookupError:   # could not tell is said so, never answered as "no such rule" (LES-PENDING-6de9d4)
        return answers.error(call.request, 503, "graph_unavailable", "the threat graph could not be asked about this rule")
    return _found(call, found, "threat rule")


#: The two views of agents.instances.
INSTANCE_STATES = ("live", "ended")


#: The largest process id a process page reads.
MAX_PID = 4_194_304


def _numbers(call: Call, *names: str) -> Optional[dict[str, float]]:
    """The query's *names* as numbers (0 when absent); None when one is not a number."""
    try:
        return {name: float(call.query.get(name) or 0) for name in names}
    except ValueError:
        return None


def _agent_instances(call: Call) -> Any:
    from ...engine import instances
    state = call.query.get("state") or "live"
    numbers = _numbers(call, "limit", "wait", "since", "until")
    if state not in INSTANCE_STATES or numbers is None:
        return answers.error(call.request, 400, "invalid_request", "state is live or ended; limit, wait, since and until are numbers")
    filters = instances.HistoryFilters(agent=call.query.get("agent") or "", project=call.query.get("project") or "",
                                       since=numbers["since"], until=numbers["until"], outcome=call.query.get("outcome") or "",
                                       kind=call.query.get("kind") or "session")
    try:
        found = call.front.agent_instances(state=state, limit=int(numbers["limit"] or 20), cursor=call.query.get("cursor"),
                                           agent=_own_agent(call), instance=own_instance(call), wait=numbers["wait"],
                                           filters=filters)
    except instances.BadFilter:
        return answers.error(call.request, 400, "invalid_request", "unknown agent, outcome or kind")
    return answers.page(found.items, found.next_cursor)


def _agent_history_facets(call: Call) -> Any:
    from ...engine import instances
    try:
        return answers.ok(call.front.agent_history_facets(call.query.get("kind") or "session"))
    except instances.BadFilter:
        return answers.error(call.request, 400, "invalid_request", "kind is session or sub-agent", param="kind")


def _agent_actions(call: Call) -> Any:
    numbers = _numbers(call, "limit")
    if numbers is None:
        return answers.error(call.request, 400, "invalid_request", "limit is a number", param="limit")
    found = call.front.agent_actions(call.ident, limit=int(numbers["limit"] or 50), cursor=call.query.get("cursor"),
                                     agent=_own_agent(call), instance=own_instance(call))
    return answers.page(found.items, found.next_cursor) if found else answers.error(call.request, 404, "not_found", "no such agent instance")


def _agent_process(call: Call) -> Any:
    if not call.ident.isdigit() or not 1 < int(call.ident) <= MAX_PID:
        return answers.error(call.request, 400, "invalid_request", "the id is a process id", param="id")
    return answers.ok(call.front.agent_process(int(call.ident)))


def _agent_profile(call: Call) -> Any:
    agent, home = call.query.get("agent") or "", call.query.get("home") or ""
    if not agent or not home:
        return answers.error(call.request, 400, "invalid_request", "agent and home are both needed",
                             param="agent" if not agent else "home")
    return _found(call, call.front.agent_profile(agent, home, call.query.get("project") or ""), "agent profile")


def _connected(call: Call) -> Any:
    """The Connected agents strip: the dashboard's own builder (``agents_routes.agents_payload``), so v1 and the
    dashboard's route can not drift; its wallet address, report counts and community agents are left out."""
    from .. import agents_routes
    sources = getattr(call.request.app.state, "agent_sources", None)
    if sources is None:
        return answers.error(call.request, 503, "engine_unavailable", "the agents screen is not set up in this app")
    cards = tuple(engine.models.ConnectedAgent(
        kind=str(row.get("framework") or ""), folder=str(row.get("workspace") or ""), label=str(row.get("workspace_label") or ""),
        active=row.get("is_active") is True, findings=int(row.get("findings") or 0), local=row.get("is_local") is True,
        blackbox_host=row.get("blackbox_host") is True, dashboard_managed=row.get("dashboard_managed") is True)
        for row in agents_routes.agents_payload(sources).get("agents") or ())
    return answers.page(cards, None)


def _found(call: Call, record: Any, what: str) -> Any:
    return answers.ok(record) if record is not None else answers.error(call.request, 404, "not_found", f"no such {what}")


#: The operations the engine serves now; every other route of the contract answers 501.
HANDLERS: dict[str, Callable[[Call], Any]] = {
    "health.get": _health, "check.run": _check, "findings.recent": _findings_recent, "findings.get": _findings_get,
    "events.read": _events, "activity.recent": _activity_recent, "overview.get": _overview,
    "threats.status": lambda call: answers.ok(call.front.threat_status()),
    "threats.lookup": _threat_lookup,
    "threats.rule": _threat_rule,
    "threats.sync": lambda call: answers.ok(call.front.start_sync()),
    "jobs.get": lambda call: _found(call, call.front.job(call.ident), "job"),
    "agents.list": lambda call: answers.page(call.front.agents(), None),
    "agents.rescan": lambda call: answers.ok(call.front.start_rescan()),
    "agents.instances": _agent_instances,
    "agents.history_facets": _agent_history_facets,
    "agents.instance": lambda call: _found(call, call.front.agent_instance(call.ident, agent=_own_agent(call),
                                                                          instance=own_instance(call)), "agent instance"),
    "agents.coverage": lambda call: answers.page(call.front.agent_coverage(), None),
    "agents.unprotected": lambda call: answers.page(call.front.agent_unprotected(), None),
    "agents.instance_actions": _agent_actions,
    "agents.profiles": lambda call: answers.page(call.front.agent_profiles(), None),
    "agents.connected": _connected,
    "agents.profile": _agent_profile,
    "agents.process": _agent_process,
    "shields.list": lambda call: answers.page(call.front.shields(), None),
    "shields.get": lambda call: _found(call, call.front.shield(call.ident), "shield"),
    "shields.network.ssh": lambda call: answers.ok(call.front.ssh_access()),
    "shields.network.freeze": lambda call: answers.ok(call.front.freeze()),
}

__all__ = ["HANDLERS", "MAX_BODY_BYTES", "MAX_VALUE_CHARS", "Call", "own_instance"]
