"""The v1 operations over the settings, agent protection, permissions, asks and held changes: parse the body as its public record, call the engine
(``engine.asks``), and answer the record, a page, a held change (428) or the error.

Usage::

    CHANGE_HANDLERS["permissions.set"](call)   # -> a JSON response

A change the engine holds for the person answers 428 ``{"approval": …}``; one it refuses answers 400
``invalid_request`` with the judge's words (413 ``too_large`` when they are more than the person can be shown). A
shield's own refusal keeps its words. An agent sees only its own permissions and asks, and its ask names the
process from the connection, never from the body.
"""

from __future__ import annotations

import json
from typing import Any, Callable

from ... import engine, shields
from . import answers
from .handlers import Call, own_instance
from .scope import AGENT

#: A shield refusal's status, as the v1 code the client maps.
SHIELD_CODES = {400: "invalid_request", 404: "not_found", 413: "too_large"}


def _record(call: Call, model: type) -> Any:
    try:
        return engine.models.read_record(model, json.loads(call.body or b"{}"))
    except (ValueError, RecursionError) as bad:   # BadRecord is a ValueError, as is a body that is not JSON
        raise _Refused(answers.error(call.request, 400, "invalid_request", str(bad) or "the body is not JSON")) from None


class _Refused(Exception):
    def __init__(self, response: Any) -> None:
        self.response = response


def _outcome(call: Call, outcome: Any, *, many: bool = False) -> Any:
    if outcome.problems:
        return answers.error(call.request, 400, "invalid_request", "; ".join(outcome.problems))
    if outcome.too_long:
        return answers.error(call.request, 413, "too_large", "this change says more than the person can be shown")
    if outcome.approval is not None:
        return answers.held(outcome.approval)
    return answers.page(outcome.value, None) if many else answers.ok(outcome.value)


def _guarded(work: Callable[[Call], Any]) -> Callable[[Call], Any]:
    def handler(call: Call) -> Any:
        try:
            return work(call)
        except _Refused as refused:
            return refused.response
        except shields.ShieldApiError as refusal:   # the shield's own words, said on purpose
            return answers.error(call.request, refusal.status, SHIELD_CODES.get(refusal.status, "internal"),
                                 refusal.message)
        except engine.configuration.NotApplied as failed:   # decided, but the save itself refused it
            return answers.error(call.request, 400, "invalid_request", str(failed))
        except engine.configuration.NotRead:   # never a guessed mode while the saved settings are read
            return answers.error(call.request, 503, "engine_unavailable", "the settings are still being read")
    return handler


def _own_agent(call: Call) -> Any:
    return call.caller.agent if call.caller.scope == AGENT else None



def _permissions(call: Call) -> Any:
    agent = call.caller.agent if call.caller.scope == AGENT else call.query.get("agent") or None
    return answers.page(call.front.asks.permissions(agent), None)


def _set_permission(call: Call) -> Any:
    return _outcome(call, call.front.asks.set_permission(_record(call, engine.models.PermissionChange)), many=True)


def _request_permission(call: Call) -> Any:
    request = _record(call, engine.models.AskRequest)
    try:
        return answers.ok(call.front.asks.ask(request, agent=call.caller.agent, pid=call.caller.pid,
                                              instance=own_instance(call)))
    except engine.asks.NotAsked:
        return answers.error(call.request, 400, "invalid_request",
                             f"{request.capability} is not asked for: it is allowed or blocked for this agent")
    except KeyError:
        return answers.error(call.request, 400, "invalid_request", f"no capability {request.capability}")


def _answer_ask(call: Call) -> Any:
    outcome = call.front.asks.answer_ask(call.ident, _record(call, engine.models.AskAnswer))
    return _outcome(call, outcome) if outcome else answers.error(call.request, 404, "not_found", "no such open ask")


def _challenge(call: Call) -> Any:
    try:
        return answers.ok(call.front.asks.challenge(call.ident))
    except engine.asks.NotConfirmable as refused:
        return answers.error(call.request, 409, "approval_expired", str(refused))


def _confirm(call: Call) -> Any:
    confirmed = call.front.asks.confirm(call.ident)
    return answers.ok(confirmed) if confirmed else answers.error(call.request, 403, "approval_denied",
                                                                 "not confirmed: protection stays on")


def _approval(call: Call) -> Any:
    found = call.front.asks.approval(call.ident)
    return answers.ok(found) if found else answers.error(call.request, 404, "not_found", "no such held change")


def _protect_agent(call: Call) -> Any:
    outcome = call.front.configuration.protect_agent(call.ident, _record(call, engine.models.AgentProtection))
    return _outcome(call, outcome) if outcome else answers.error(call.request, 404, "not_found", "no such agent")


def _forget_agent(call: Call) -> Any:
    outcome = call.front.configuration.forget_custom(call.ident)
    return _outcome(call, outcome) if outcome else answers.error(call.request, 404, "not_found",
                                                                 "no custom agent by that name is bound")


CHANGE_HANDLERS: dict[str, Callable[[Call], Any]] = {name: _guarded(work) for name, work in {
    "settings.get": lambda call: answers.ok(call.front.configuration.settings()),
    "settings.update": lambda call: _outcome(call, call.front.configuration.update_settings(
        _record(call, engine.models.SettingsChange))),
    "agents.protect": _protect_agent,
    "agents.forget": _forget_agent,
    "protection.get": lambda call: answers.ok(call.front.configuration.protection_state()),
    "protection.set": lambda call: _outcome(call, call.front.configuration.set_protection(
        _record(call, engine.models.ProtectionChange))),
    "threats.accept_listing": lambda call: _outcome(call, call.front.configuration.accept_listing()),
    "permissions.list": _permissions,
    "permissions.set": _set_permission,
    "permissions.requests": lambda call: answers.page(call.front.asks.asks(_own_agent(call), own_instance(call)), None),
    "permissions.request": _request_permission,
    "permissions.answer": _answer_ask,
    "approvals.waiting": lambda call: answers.page(call.front.asks.approvals_waiting(), None),
    "approvals.get": _approval,
    "approvals.challenge": _challenge,
    "approvals.confirm": _confirm,
}.items()}

__all__ = ["CHANGE_HANDLERS", "SHIELD_CODES"]
