"""``FakeEngine``: a test engine for the SDK's own tests and for developers' tests — no Blackbox install.

Usage::

    from blackbox_sdk.testing import FakeEngine
    from blackbox_sdk.models import Verdict

    with FakeEngine() as fake:
        fake.script_check(Verdict(decision="block", reason="verified threat"))
        bb = fake.connect()                     # owner: the fake writes its own home, record and key
        agent = fake.connect(as_agent=True)     # agent scope: may check, never change
        fake.hold_changes = True                # every holdable change answers 428 until fake.approve(id)
        ...

It serves the v1 contract on a free loopback port: the connection proof, a scripted ``check``, findings
you add, held changes you approve or deny, and the settings. It enforces each route's scopes from the
generated route table exactly as the engine does — an agent may never change state (403
``agent_cannot_change``), an unidentified caller (``fake.callers_are_unidentified = True``) reads nothing
but health, check and the threat status (401) — and answers every failure with the error envelope. A
route it does not serve answers 501 with code ``internal``, never a made-up success. The contract suite
runs the same tests against this fake and the real engine, so the two can not drift.
"""

from __future__ import annotations

import dataclasses
import json
import re
import secrets
import shutil
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import parse_qs, urlsplit

from . import client, discovery, models, proof
from .routes import ROUTES, Route

_ROUTES = [(route, re.compile("^" + re.escape(route.path).replace(r"\{id\}", "([^/]+)") + "$")) for route in ROUTES]


def _plain(record: object) -> object:
    """A record as JSON (its ``extra`` left out)."""
    if dataclasses.is_dataclass(record):
        return {item.name: _plain(getattr(record, item.name)) for item in dataclasses.fields(record)
                if item.name != "extra"}
    if isinstance(record, (list, tuple)):
        return [_plain(item) for item in record]
    if isinstance(record, dict):
        return {key: _plain(value) for key, value in record.items()}
    return record


class _Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class FakeEngine:
    """A local test engine (module doc). Use it as a context manager; it removes its home on exit."""

    #: The operations it serves; every other v1 route answers 501.
    SERVED = ("health.get", "check.run", "findings.recent", "findings.get", "approvals.waiting", "approvals.get",
              "settings.get", "settings.update", "threats.status")

    def __init__(self, *, engine_version: str = client.MIN_ENGINE_VERSION):
        self.engine_version = engine_version
        self.instance_id = "fake-" + secrets.token_hex(4)
        self.key = secrets.token_urlsafe(32)
        self.callers_are_unidentified = False
        self.hold_changes = False
        self.calls: list[tuple[str, str]] = []   # (operation, scope)
        self._verdict = models.Verdict(decision="allow", checked=True)
        self._findings: list[models.Finding] = []
        self._settings = models.Settings(mode="block")
        self._held: dict[str, tuple[models.Approval, Callable[[], None]]] = {}
        self._lock = threading.Lock()
        self.home = Path(tempfile.mkdtemp(prefix="blackbox-fake-"))
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler_class())
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, name="blackbox-fake-engine", daemon=True)

    # -- the test's controls -------------------------------------------------------------------------------
    def connect(self, *, as_agent: bool = False) -> client.Client:
        """A client connected to this fake (owner unless *as_agent*)."""
        return client.connect(home=self.home, as_agent=as_agent)

    def script_check(self, verdict: models.Verdict) -> None:
        """Every check answers *verdict* from now on."""
        self._verdict = verdict

    def add_finding(self, finding: models.Finding) -> None:
        with self._lock:
            self._findings.append(finding)

    def approve(self, approval_id: str) -> None:
        """The person said yes: the held change applies."""
        self._close(approval_id, "approved")

    def deny(self, approval_id: str) -> None:
        self._close(approval_id, "denied")

    def __enter__(self) -> FakeEngine:
        record = {"api": client.API, "engine_version": self.engine_version, "port": self.port, "pid": 0,
                  "started_at": 0, "instance_id": self.instance_id}
        (self.home / discovery.RECORD_FILE).write_text(json.dumps(record), encoding="utf-8")
        key_file = self.home / discovery.KEY_FILE
        key_file.write_text(self.key + "\n", encoding="utf-8")
        key_file.chmod(0o600)
        self._thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        shutil.rmtree(self.home, ignore_errors=True)

    # -- serving ---------------------------------------------------------------------------------------------
    def _close(self, approval_id: str, state: str) -> None:
        with self._lock:
            approval, apply = self._held[approval_id]
            self._held[approval_id] = (dataclasses.replace(approval, state=state), lambda: None)
        if state == "approved":
            apply()

    def _scope(self, token: str) -> str:
        if token and secrets.compare_digest(token, self.key):
            return "owner"
        return "unidentified" if self.callers_are_unidentified else "agent"

    def _admit(self, route: Route, scope: str) -> None:
        if scope in route.scopes:
            return
        if scope == "unidentified":
            raise _Refused(401, "not_authorized", "this route needs a credential")
        if scope == "agent" and route.changes:
            raise _Refused(403, "agent_cannot_change", "an agent can not change this")
        raise _Refused(403, "scope_refused", "this caller's scope can not use this route")

    def _hold(self, summary: str, apply: Callable[[], None]) -> dict:
        approval = models.Approval(id="a-" + secrets.token_hex(4), summary=summary, state="waiting",
                                   expires_at=time.time() + 120)
        with self._lock:
            self._held[approval.id] = (approval, apply)
        raise _HeldChange(approval)

    def _serve(self, route: Route, ident: str, query: dict, body: dict) -> object:
        op = route.operation
        if op == "health.get":
            nonce = query.get("nonce", "")
            return models.Health(state="on", api=client.API, engine_version=self.engine_version, home=str(self.home),
                                 instance_id=self.instance_id,
                                 proof=proof.sign(self.key, nonce, self.port, self.instance_id) if nonce else None)
        if op == "check.run":
            return self._verdict
        if op == "findings.recent":
            limit, offset = int(query.get("limit") or 20), int(query.get("cursor") or 0)
            items = self._findings[offset:offset + limit]
            more = len(self._findings) > offset + limit
            return {"items": _plain(items), "next_cursor": str(offset + limit) if more else None}
        if op == "findings.get":
            return next((item for item in self._findings if item.id == ident), None) or _missing()
        if op == "approvals.waiting":
            return {"items": _plain([a for a, _ in self._held.values() if a.state == "waiting"]), "next_cursor": None}
        if op == "approvals.get":
            return (self._held.get(ident) or (None,))[0] or _missing()
        if op == "settings.get":
            return self._settings
        if op == "settings.update":
            return self._update_settings(body)
        if op == "threats.status":
            return models.ThreatStatus(state="synced")
        raise _Refused(501, "internal", f"the fake engine does not serve {op}")

    def _update_settings(self, body: dict) -> models.Settings:
        change = {name: body[name] for name in ("mode", "block_severity") if body.get(name) is not None}

        def apply() -> None:
            self._settings = dataclasses.replace(self._settings, **change)

        if self.hold_changes:
            self._hold("change protection settings", apply)
        apply()
        return self._settings

    def _answer(self, method: str, raw_path: str, token: str, body: dict) -> tuple[int, object]:
        url = urlsplit(raw_path)
        query = {name: values[0] for name, values in parse_qs(url.query).items()}
        for route, pattern in _ROUTES:
            found = pattern.match(url.path)
            if found and route.method == method:
                scope = self._scope(token)
                self.calls.append((route.operation, scope))
                self._admit(route, scope)
                return 200, _plain(self._serve(route, found.group(1) if found.groups() else "", query, body))
        raise _Refused(404, "not_found", f"no v1 route {method} {url.path}")

    def _handler_class(self) -> type:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                pass

            def _reply(self, method: str) -> None:
                request_id = "fake-" + secrets.token_hex(4)
                length = int(self.headers.get("content-length") or 0)
                try:
                    body = json.loads(self.rfile.read(length) or b"{}") if length else {}
                    status, answer = fake._answer(method, self.path, self.headers.get("X-Blackbox-Token", ""), body)
                except _HeldChange as held:
                    status, answer = 428, {"approval": _plain(held.approval)}
                except _Refused as refused:
                    status, answer = refused.status, {"error": {
                        "code": refused.code, "message": refused.message, "request_id": request_id,
                        "doc_url": f"http://127.0.0.1:{fake.port}/docs/errors/{refused.code}", "retryable": False,
                        "details": {}}}
                data = json.dumps(answer).encode("utf-8")
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.send_header("X-Request-Id", request_id)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                self._reply("GET")

            def do_POST(self) -> None:
                self._reply("POST")

        return Handler


class _HeldChange(Exception):
    def __init__(self, approval: models.Approval):
        super().__init__(approval.id)
        self.approval = approval


def _missing() -> Optional[object]:
    raise _Refused(404, "not_found", "no such item")


__all__ = ["FakeEngine"]
