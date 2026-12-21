"""``connect()`` and the :class:`Client`: the one connection rule (engine SDK design §3, DEC-271).

Usage::

    import blackbox_sdk
    bb = blackbox_sdk.connect()                 # the person's own program: owner scope when it holds the key
    bb = blackbox_sdk.connect(as_agent=True)    # code an agent runs: never reads the key, agent scope
    bb.health().state                           # "on" | "degraded" | "off"
    bb.scope                                    # "owner" or "agent" (the engine decides agent vs unidentified)
    bb.check("bash", {"command": "ls"})         # a Verdict, never an exception (fail-open policy: check's doc)

How a connection is made, in order:

1. **Home.** ``home=``, else ``BLACKBOX_HOME``; else the engine on ``port=`` / ``BLACKBOX_PORT`` / 9700 is
   asked (``GET /api/v1/health``) and the home it names is believed only when that home's record names
   the same port.
2. **Record.** ``<home>/engine.json`` gives the port and the instance; none is :class:`EngineNotRunning`.
3. **Proof, then key.** An owner client reads ``<home>/dashboard-change.key``; it sends a fresh nonce and
   sends the key only when the engine signed that nonce for the recorded port and instance. A key it
   may not use (missing, refused by an agent's sandbox, readable by others) gives agent scope: no
   secret is sent at all.
4. **Version.** An engine older than :data:`MIN_ENGINE_VERSION` is :class:`EngineTooOld`.

A 401 re-reads the record and the key once (the engine restarted with a new key) and retries once.
The token lives in memory only and is never shown (``repr``, ``str``, errors).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, Mapping, Optional

from . import discovery, errors, namespaces, proof
from .models import Health, Verdict
from .transport import Answer, Transport

if TYPE_CHECKING:
    from .agent import Agent

#: The API this client speaks, and the oldest engine that serves it.
API = "v1"
MIN_ENGINE_VERSION = "1.10.0"
DEFAULT_TIMEOUT = 5.0
HEALTH_PATH, CHECK_PATH = "/api/v1/health", "/api/v1/check"
ALLOW, BLOCK = "allow", "block"
#: The decisions a verdict may carry; anything else is not a verdict.
DECISIONS = frozenset({"allow", "flag", "ask", "block"})
OWNER, AGENT = "owner", "agent"


def _version(text: str) -> tuple[int, ...]:
    parts = []
    for piece in text.split("+")[0].split("-")[0].split("."):
        parts.append(int(piece) if piece.isdigit() else 0)
    return tuple(parts)


def _health_of(body: object) -> Health:
    return Health.from_json(body)


class AgentClient:
    """A connection with no secret: what code an agent runs may use (Elias's rule, FIX-1092). The engine
    names the caller from its connection and answers only about itself. Namespaces: ``check``,
    ``findings`` (its own), ``permissions`` (its own, and asking), ``threats`` (status, lookup)."""

    def __init__(self, record: discovery.EngineRecord, transport: Transport, token: str, *, as_agent: bool):
        self._record, self._transport, self._token, self._as_agent = record, transport, token, as_agent
        self.findings = namespaces.Findings(self)
        self.permissions = self._permissions()
        self.threats = self._threats()

    def _permissions(self) -> namespaces.AgentPermissions:
        return namespaces.AgentPermissions(self)

    def _threats(self) -> namespaces.Threats:
        return namespaces.Threats(self)

    @property
    def home(self) -> Path:
        return self._record.home

    @property
    def scope(self) -> str:
        return OWNER if self._token else AGENT

    def __repr__(self) -> str:
        return f"<blackbox_sdk.{type(self).__name__} {self.scope} port={self._record.port} home={str(self.home)!r}>"

    __str__ = __repr__

    def health(self) -> Health:
        """The engine's coarse health."""
        return _health_of(self.request("GET", HEALTH_PATH).body)

    def agent(self, name: str, *, on_unavailable: str = ALLOW, ask_timeout: float = 0.0) -> Agent:
        """Protect your own agent or bot: ``agent.check``, ``@agent.guard``, ``agent.session`` (see
        :class:`~blackbox_sdk.agent.Agent`). Fail-open by default; ``on_unavailable="block"`` fails closed."""
        from .agent import Agent
        return Agent(self, name, on_unavailable=on_unavailable, ask_timeout=ask_timeout)

    def check(self, tool: str, args: Optional[Mapping[str, object]] = None, *, cwd: str = "",
              timeout: Optional[float] = None, on_unavailable: str = ALLOW, agent: Optional[str] = None,
              session: Optional[str] = None) -> Verdict:
        """Blackbox's verdict on one action before it runs. Never raises for the engine's sake.

        COOPERATIVE, NOT A BOUNDARY (Sara's S3): it protects a program that calls it and obeys it; a
        program that skips it is protected only by Blackbox's hooks and sandbox. When it can not get a
        verdict, ``checked`` is False and ``reason`` says why:

        * the engine is not there (nothing listens, no record): *on_unavailable* — ``"allow"`` by
          default (fail-open: Blackbox broken never stops the work), or ``"block"``;
        * the engine was reached and gave anything but a verdict (late, an error, a half-formed
          answer): ``block`` — a call Blackbox was asked about and did not judge is refused.
        """
        if on_unavailable not in (ALLOW, BLOCK):
            raise ValueError("on_unavailable is 'allow' or 'block'")
        body: dict[str, object] = {"tool": tool, "args": dict(args or {}), "cwd": cwd}
        body.update({name: value for name, value in (("agent", agent), ("session", session)) if value})
        try:
            answer = self.request("POST", CHECK_PATH, body=body, timeout=timeout)
        except errors.EngineNotRunning:
            return _unchecked(on_unavailable, "engine_not_running")
        except errors.BlackboxError as failure:
            return _unchecked(BLOCK, failure.code)
        verdict = Verdict.from_json(answer.body)
        if answer.status != 200 or verdict.decision not in DECISIONS or not isinstance(verdict.findings, tuple):
            return _unchecked(BLOCK, "not_a_verdict")
        return verdict

    def request(self, method: str, path: str, *, query: Optional[Mapping[str, str]] = None, body: object = None,
                timeout: Optional[float] = None) -> Answer:
        """Send one v1 request with this client's credential. A 428 (held for the person) is returned;
        every other failure raises its typed error. The namespaces are built on this."""
        try:
            return self._transport.send(method, path, query=query, body=body, token=self._token, timeout=timeout)
        except errors.NotAuthorized:
            if not self._token:
                raise
            self._reconnect()
            return self._transport.send(method, path, query=query, body=body, token=self._token, timeout=timeout)

    def _reconnect(self) -> None:
        """Once, after a 401: the engine may have restarted with a new key and record."""
        fresh = _establish(self._record.home, self._transport.timeout, as_agent=self._as_agent)
        self._record, self._transport, self._token = fresh._record, fresh._transport, fresh._token
        if not self._token:
            raise errors.NotAuthorized("the engine no longer accepts this program's key")


class Client(AgentClient):
    """The person's own program, holding the owner key: every namespace. Build it with :func:`connect`."""

    def __init__(self, record: discovery.EngineRecord, transport: Transport, token: str, *, as_agent: bool):
        super().__init__(record, transport, token, as_agent=as_agent)
        self.settings = namespaces.Settings(self)
        self.approvals = namespaces.Approvals(self)
        self.agents = namespaces.Agents(self)
        self.shields = namespaces.Shields(self)
        self.jobs = namespaces.Jobs(self)

    def _permissions(self) -> namespaces.Permissions:
        return namespaces.Permissions(self)

    def _threats(self) -> namespaces.OwnerThreats:
        return namespaces.OwnerThreats(self)


def _unchecked(decision: str, reason: str) -> Verdict:
    return Verdict(decision=decision, checked=False, reason=reason,
                   message="Blackbox could not judge this call" + (": refused" if decision == BLOCK else ""))


def _prove(transport: Transport, record: discovery.EngineRecord, key: str) -> Health:
    nonce = proof.new_nonce()
    answer = transport.send("GET", HEALTH_PATH, query={"nonce": nonce})
    signed = answer.body.get("proof") if isinstance(answer.body, dict) else None
    if not proof.verify(key, nonce, record.port, record.instance_id, signed):
        raise errors.EngineIdentityUnproven(
            f"the program on port {record.port} could not prove it is the engine recorded in {record.home}; "
            "the key was not sent")
    return _health_of(answer.body)


def _check_version(health: Health) -> None:
    if health.api != API or _version(health.engine_version) < _version(MIN_ENGINE_VERSION):
        raise errors.EngineTooOld(
            f"this SDK needs Blackbox {MIN_ENGINE_VERSION} or newer (API {API}); "
            f"you have {health.engine_version or 'an unknown version'}")


def _establish(home: Path, timeout: float, *, as_agent: bool, expected_port: Optional[int] = None) -> AgentClient:
    record = discovery.read_record(home)
    if expected_port is not None and record.port != expected_port:
        raise errors.EngineIdentityUnproven(
            f"the engine on port {expected_port} names {home}, whose record is for port {record.port}")
    transport = Transport("127.0.0.1", record.port, timeout=timeout)
    key = "" if as_agent else discovery.read_owner_key(home)
    if key:
        health = _prove(transport, record, key)
    else:
        health = _health_of(transport.send("GET", HEALTH_PATH).body)
    _check_version(health)
    return (Client if key else AgentClient)(record, transport, key, as_agent=as_agent)


def connect(*, home: Optional[os.PathLike] = None, port: Optional[int] = None, as_agent: bool = False,
            timeout: float = DEFAULT_TIMEOUT, environ: Mapping[str, str] = os.environ) -> AgentClient:
    """Connect to the local engine (module doc: the order it is found and proven in). A :class:`Client`
    when this program holds the owner key, else an :class:`AgentClient` that holds no secret."""
    chosen = discovery.home_from(home, environ)
    if chosen is not None:
        return _establish(chosen, timeout, as_agent=as_agent)
    asked = discovery.port_from(port, environ)
    named = _health_of(Transport("127.0.0.1", asked, timeout=timeout).send("GET", HEALTH_PATH).body).home
    if not named:
        raise errors.EngineIdentityUnproven(f"the program on port {asked} does not name an engine home")
    return _establish(Path(named), timeout, as_agent=as_agent, expected_port=asked)


__all__ = ["API", "MIN_ENGINE_VERSION", "AgentClient", "Client", "connect"]
