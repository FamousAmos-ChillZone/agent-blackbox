"""Who is asking a v1 route, decided per request (engine SDK design §4; security review S1).

Usage::

    caller = resolve(request, change_token)   # -> Caller(scope="owner"|"agent"|"unidentified", agent, pid)
    refusal = admit(route, caller)            # None, or (status, code, message)

* OWNER — the request carries the bearer derived from the change token (``engine.bearer_token``, never the token
  itself) AND the process holding the connection is not an agent's (S1: a hooks-only agent that read the key
  file is downgraded to AGENT, and a HIGH finding is recorded). When that process's parents can not be read, S1
  could not look: such an owner READS, and a change answers ``caller_unverified`` (security review P1);
* AGENT — no owner credential, and the asking process descends from an agent this machine knows;
* UNIDENTIFIED — anything else, an ancestry that could not be read included (never a guessed agent).
"""

from __future__ import annotations

import logging
import re
import secrets
from dataclasses import dataclass, replace
from typing import Any, Optional

from ... import agent_hooks, audit, engine
from ..session_gate import asker_of

OWNER, AGENT, UNIDENTIFIED = engine.contract.OWNER, engine.contract.AGENT, engine.contract.UNIDENTIFIED
TOKEN_HEADER = "x-blackbox-token"
#: How an SDK names itself on every request (``python/0.1.0``, ``ts/0.1.0``); read only in this exact form.
CLIENT_HEADER = "blackbox-client"
CLIENT_FORM = re.compile(r"(python|ts)/[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:[-+][0-9A-Za-z.]{1,20})?")
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Caller:
    """The caller of one request: its scope, the agent it is (catalogue id; "" for none), its process, and whether
    that process's parents could be read (``verified``: an owner whose ancestry is unread may read, not change; no
    caller whose ancestry is unread uses a ``custom:`` name)."""

    scope: str
    agent: str = ""
    pid: int = 0
    verified: bool = True
    #: The asking process's program and the signer that vouches for it ("" when unknown): what a ``custom:`` agent
    #: name binds to (``engine.custom_agents``).
    program: str = ""
    signer: str = ""
    #: The whole process lookup this caller was decided from (None: none was made), for a check that needs more of it
    #: than the scope — the companion app's (``approval_routes.companion_caller``).
    asker: Optional[agent_hooks.Asker] = None
    #: The SDK the request names (``python/0.1.0``; "" when it names none, or not in the exact form: never free text).
    client: str = ""


def record_high(*, agent: str, pid: int, client: str = "") -> None:
    """S1's HIGH finding: Blackbox's owner key was used from an agent's process."""
    finding = {"identifier": "blackbox-owner-key-from-agent", "category": "escalation", "severity": "high",
               "title": "An agent's process used Blackbox's owner key", "tool_name": "blackbox-api",
               "confirmed": True, "source": "custom"}
    audit.record(event="sdk.owner_key_from_agent", findings=[finding],
                 detail={"agent": agent, "pid": pid, **({"client": client} if client else {})})
    logger.warning("blackbox: the owner key was used from agent %s (pid %s); treated as that agent", agent, pid)


def client_of(request: Any) -> str:
    """The SDK *request* names in ``Blackbox-Client`` (``python/0.1.0``), only in its exact form, else ""."""
    named = str(request.headers.get(CLIENT_HEADER, "") or "")
    return named if CLIENT_FORM.fullmatch(named) else ""


def resolve(request: Any, change_token: str) -> Caller:
    """The caller of *request* (module doc), with the SDK it names (:func:`client_of`)."""
    caller = _resolved(request, change_token)
    client = client_of(request)
    return replace(caller, client=client) if client else caller


def _resolved(request: Any, change_token: str) -> Caller:
    presented = request.headers.get(TOKEN_HEADER, "")
    owner = bool(presented and change_token) and secrets.compare_digest(
        presented.encode("utf-8"), engine.bearer_token(change_token).encode("utf-8"))
    asker = asker_of(request)
    agent = asker.agent if asker.pid and asker.read else ""
    program = asker.program if asker.pid else ""
    read = bool(asker.pid and asker.read)
    if owner and agent:
        record_high(agent=agent, pid=asker.pid, client=client_of(request))
        return Caller(AGENT, agent, asker.pid, program=program, signer=asker.signer, asker=asker)
    if owner:   # P1: S1 could not look at an unread ancestry, so such an owner reads but never changes
        return Caller(OWNER, "", asker.pid, verified=read, program=program, signer=asker.signer, asker=asker)
    if agent:
        return Caller(AGENT, agent, asker.pid, program=program, signer=asker.signer, asker=asker)
    # T2: an unidentified caller's ancestry is recorded too — it may use a bound name only when it was read.
    return Caller(UNIDENTIFIED, "", asker.pid, verified=read, program=program, signer=asker.signer, asker=asker)


def admit(route: engine.contract.Route, caller: Caller) -> Optional[tuple[int, str, str]]:
    """None when *caller* may use *route*; else the refusal: (status, code, message)."""
    if caller.scope == OWNER and route.changes and not caller.verified:
        return 403, "caller_unverified", ("could not tell whether the asking process is an agent's (its parents "
                                          "could not be read); a change needs that answered")
    if caller.scope in route.scopes:
        return None
    if caller.scope == UNIDENTIFIED:
        return 401, "not_authorized", "this route needs a credential"
    if caller.scope == AGENT and route.changes:
        return 403, "agent_cannot_change", "an agent can not change this"
    return 403, "scope_refused", "this caller's scope can not use this route"


__all__ = ["AGENT", "OWNER", "UNIDENTIFIED", "Caller", "admit", "record_high", "resolve"]
