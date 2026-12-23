"""Who is asking a v1 route, decided per request (engine SDK design §4; security review S1).

Usage::

    caller = resolve(request, change_token)   # -> Caller(scope="owner"|"viewer"|"agent"|"unidentified", agent, pid)
    refusal = admit(route, caller)            # None, or (status, code, message)

* OWNER — the request carries the bearer derived from the change token (``engine.bearer_token``, never the token
  itself) AND the process holding the connection is not an agent's (S1: a hooks-only agent that read the key
  file is downgraded to AGENT, and a HIGH finding is recorded). When that process's parents can not be read, S1
  could not look: such an owner READS, and a change answers ``caller_unverified`` (security review P1);
* VIEWER — the request carries the read-only view's key (``engine.viewer_token``, derived one way from the change
  token: never the bearer) from a process that is no agent's (DEC-332). From an agent's process the key is that
  AGENT's, with S1's HIGH finding as for the owner's bearer; from a process whose parents can not be read it is
  UNIDENTIFIED on every route: the view's key is a read credential for its proxy, never for a process nobody could
  place;
* AGENT — no owner credential, and the asking process descends from an agent this machine knows;
* UNIDENTIFIED — anything else, an ancestry that could not be read included (never a guessed agent).

``admit`` refuses a VIEWER on every route that does not list it: ``read_only_view`` on a write (any method but GET,
a change, a held change), ``scope_refused`` on a read.
"""

from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from typing import Any, Optional

from ... import audit, engine
from ..session_gate import asker_of

OWNER, AGENT, UNIDENTIFIED, VIEWER = (engine.contract.OWNER, engine.contract.AGENT, engine.contract.UNIDENTIFIED,
                                      engine.contract.VIEWER)
TOKEN_HEADER = "x-blackbox-token"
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


def record_high(*, agent: str, pid: int) -> None:
    """S1's HIGH finding: Blackbox's owner key was used from an agent's process (its bearer, or the read-only view's
    key derived from it: either means the agent read a key file it is refused)."""
    finding = {"identifier": "blackbox-owner-key-from-agent", "category": "escalation", "severity": "high",
               "title": "An agent's process used Blackbox's owner key or its read-only key", "tool_name": "blackbox-api",
               "confirmed": True, "source": "custom"}
    audit.record(event="sdk.owner_key_from_agent", findings=[finding], detail={"agent": agent, "pid": pid})
    logger.warning("blackbox: the owner key was used from agent %s (pid %s); treated as that agent", agent, pid)


def _presents(request: Any, expected: str) -> bool:
    """Whether *request*'s token header is *expected* (constant time; compared as UTF-8 bytes, as the browser
    boundary compares: ``compare_digest`` refuses a str outside ASCII)."""
    presented = request.headers.get(TOKEN_HEADER, "")
    return bool(presented and expected) and secrets.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def presents_viewer_key(request: Any, change_token: str) -> bool:
    """Whether *request* carries the read-only view's key (no process is looked up: the delegated routes' check)."""
    return bool(change_token) and _presents(request, engine.viewer_token(change_token))


def resolve(request: Any, change_token: str) -> Caller:
    """The caller of *request* (module doc)."""
    owner = bool(change_token) and _presents(request, engine.bearer_token(change_token))
    viewer = not owner and presents_viewer_key(request, change_token)
    asker = asker_of(request)
    agent = asker.agent if asker.pid and asker.read else ""
    program = asker.program if asker.pid else ""
    read = bool(asker.pid and asker.read)
    if (owner or viewer) and agent:   # either key from an agent's process: that agent, never more (S1)
        record_high(agent=agent, pid=asker.pid)
        return Caller(AGENT, agent, asker.pid, program=program, signer=asker.signer)
    if owner:   # P1: S1 could not look at an unread ancestry, so such an owner reads but never changes
        return Caller(OWNER, "", asker.pid, verified=read, program=program, signer=asker.signer)
    if viewer and read:
        return Caller(VIEWER, "", asker.pid, program=program, signer=asker.signer)
    if agent:
        return Caller(AGENT, agent, asker.pid, program=program, signer=asker.signer)
    # T2: an unidentified caller's ancestry is recorded too — it may use a bound name only when it was read.
    return Caller(UNIDENTIFIED, "", asker.pid, verified=read, program=program, signer=asker.signer)


def admit(route: engine.contract.Route, caller: Caller) -> Optional[tuple[int, str, str]]:
    """None when *caller* may use *route*; else the refusal: (status, code, message)."""
    if caller.scope == OWNER and route.changes and not caller.verified:
        return 403, "caller_unverified", ("could not tell whether the asking process is an agent's (its parents "
                                          "could not be read); a change needs that answered")
    if caller.scope in route.scopes:
        return None
    if caller.scope == UNIDENTIFIED:
        return 401, "not_authorized", "this route needs a credential"
    if caller.scope == VIEWER:
        if route.method != "GET" or route.changes or route.may_hold:
            return 403, "read_only_view", "the dashboard's read-only view changes nothing"
        return 403, "scope_refused", "the dashboard's read-only view does not read this"
    if caller.scope == AGENT and route.changes:
        return 403, "agent_cannot_change", "an agent can not change this"
    return 403, "scope_refused", "this caller's scope can not use this route"


__all__ = ["AGENT", "OWNER", "UNIDENTIFIED", "VIEWER", "Caller", "admit", "presents_viewer_key", "record_high", "resolve"]
