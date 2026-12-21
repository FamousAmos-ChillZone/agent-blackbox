"""``connect()`` and the :class:`Client`: the one connection rule (engine SDK design §3, DEC-271).

Usage::

    import blackbox_sdk
    bb = blackbox_sdk.connect()                 # the person's own program: owner scope when it holds the key
    bb = blackbox_sdk.connect(as_agent=True)    # code an agent runs: never reads the key, agent scope
    bb.health().state                           # "on" | "degraded" | "off"
    bb.scope                                    # "owner" or "agent" (the engine decides agent vs unidentified)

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
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

from . import discovery, errors, proof
from .transport import Answer, Transport

#: The API this client speaks, and the oldest engine that serves it.
API = "v1"
MIN_ENGINE_VERSION = "1.10.0"
DEFAULT_TIMEOUT = 5.0
HEALTH_PATH = "/api/v1/health"
OWNER, AGENT = "owner", "agent"


@dataclass(frozen=True)
class Health:
    """The engine's coarse health (any scope): its state, what it serves and where it lives."""

    state: str
    api: str
    engine_version: str
    home: str
    instance_id: str


def _version(text: str) -> tuple[int, ...]:
    parts = []
    for piece in text.split("+")[0].split("-")[0].split("."):
        parts.append(int(piece) if piece.isdigit() else 0)
    return tuple(parts)


def _health_of(body: object) -> Health:
    data = body if isinstance(body, dict) else {}
    return Health(state=str(data.get("state", "")), api=str(data.get("api", "")),
                  engine_version=str(data.get("engine_version", "")), home=str(data.get("home", "")),
                  instance_id=str(data.get("instance_id", "")))


class Client:
    """A connection to one local engine. Build it with :func:`connect`."""

    def __init__(self, record: discovery.EngineRecord, transport: Transport, token: str, *, as_agent: bool):
        self._record, self._transport, self._token, self._as_agent = record, transport, token, as_agent

    @property
    def home(self) -> Path:
        return self._record.home

    @property
    def scope(self) -> str:
        return OWNER if self._token else AGENT

    def __repr__(self) -> str:
        return f"<blackbox_sdk.Client {self.scope} port={self._record.port} home={str(self.home)!r}>"

    __str__ = __repr__

    def health(self) -> Health:
        """The engine's coarse health."""
        return _health_of(self.request("GET", HEALTH_PATH).body)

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


def _establish(home: Path, timeout: float, *, as_agent: bool, expected_port: Optional[int] = None) -> Client:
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
    return Client(record, transport, key, as_agent=as_agent)


def connect(*, home: Optional[os.PathLike] = None, port: Optional[int] = None, as_agent: bool = False,
            timeout: float = DEFAULT_TIMEOUT, environ: Mapping[str, str] = os.environ) -> Client:
    """Connect to the local engine (module doc: the order it is found and proven in)."""
    chosen = discovery.home_from(home, environ)
    if chosen is not None:
        return _establish(chosen, timeout, as_agent=as_agent)
    asked = discovery.port_from(port, environ)
    named = _health_of(Transport("127.0.0.1", asked, timeout=timeout).send("GET", HEALTH_PATH).body).home
    if not named:
        raise errors.EngineIdentityUnproven(f"the program on port {asked} does not name an engine home")
    return _establish(Path(named), timeout, as_agent=as_agent, expected_port=asked)


__all__ = ["API", "MIN_ENGINE_VERSION", "Client", "Health", "connect"]
