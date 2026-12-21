"""``FakeEngine``: a test engine for the SDK's own tests and for developers' tests — no Blackbox install.

Usage::

    from blackbox.testing import FakeEngine
    from blackbox.models import Verdict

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
from typing import Optional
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
    def __init__(self, status: int, code: str, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.status, self.code, self.message, self.retryable = status, code, message, retryable


class FakeEngine:
    """A local test engine (module doc). Use it as a context manager; it removes its home on exit."""

    #: The operations it serves; every other v1 route answers 501.
    SERVED = ("health.get", "check.run", "events.read", "findings.recent", "findings.get", "approvals.waiting", "approvals.get",
              "settings.get", "settings.update", "threats.status", "threats.lookup", "permissions.request",
              "permissions.requests", "shields.list", "agents.list")
    #: What ``trouble_on_check`` can make a check answer: no verdict in time, an error, or a body that
    #: is not a verdict (the client must block on each, Sara's S3).
    TROUBLES = ("late", "error", "not-a-verdict", "unknown-decision", "dropped", "cut", "malformed", "garbage")

    def __init__(self, *, engine_version: str = client.MIN_ENGINE_VERSION):
        self.engine_version = engine_version
        self.instance_id = "fake-" + secrets.token_hex(4)
        self.key = secrets.token_urlsafe(32)
        self.callers_are_unidentified = False
        self.hold_changes = False
        #: Answer every held change at once ("approved" or "denied"), as if the person did: for tests
        #: that can not step in while the client waits (another process, another language).
        self.answer_held: Optional[str] = None
        #: Answer every ask a check raises at once ("allowed" or "denied"); None leaves it waiting.
        self.answer_asks: Optional[str] = None
        self.calls: list[tuple[str, str]] = []   # (operation, scope)
        self.checked: list[dict] = []            # every check's body, in order
        self.tokens_seen: list[str] = []         # every credential a request carried, in order
        self.impostor_tokens: list[str] = []     # what an impostor on the port was sent (swap_in_impostor)
        self._impostor: Optional[ThreadingHTTPServer] = None
        self.trouble_on_check: Optional[str] = None
        self.shields = [models.ShieldStatus(id="file-shield", name="File Shield", enabled=True, blocking=True)]
        self.agents = [models.Agent(id="claude-code", name="Claude Code", installed=True, protected=True)]
        self._asks: list[models.Ask] = []
        self._released = threading.Event()
        self._failures: dict[str, list[int]] = {}   # operation -> statuses to answer first
        #: The event log: (seq, Event) newest last; at most ``max_events`` kept (older ones are gone: a gap).
        self.max_events = 1000
        self._events: list[tuple[int, models.Event]] = []
        self._epoch, self._seq = "e" + secrets.token_hex(3), 0
        self._new_event = threading.Condition()
        self._verdict = models.Verdict(decision="allow", checked=True)
        self._findings: list[models.Finding] = []
        self._settings = models.Settings(mode="block")
        self._held: dict[str, tuple[models.Approval, str]] = {}   # id -> (approval, the held body's key)
        self._resendable: set[str] = set()                       # approved bodies not yet sent again
        self._lock = threading.Lock()
        self.home = Path(tempfile.mkdtemp(prefix="blackbox-fake-"))
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler_class())
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, name="blackbox-fake-engine", daemon=True)   # health: allow HX012 -- the client imports nothing of Hermes; a test server's thread carries no profile scope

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
        self.emit("finding", finding.id, finding.title)

    def emit(self, kind: str, ref: str = "", summary: str = "") -> models.Event:
        """Append one event to the log (the oldest beyond ``max_events`` are dropped) and wake long-polls."""
        with self._new_event:
            self._seq += 1
            event = models.Event(cursor=f"{self._epoch}.{self._seq}", kind=kind, at=time.time(), ref=ref,
                                 summary=summary)
            self._events = [*self._events, (self._seq, event)][-self.max_events:]
            self._new_event.notify_all()
        return event

    def reset_events(self) -> None:
        """The log is lost (as after an engine reinstall): a new epoch, nothing kept. Cursors from before get a gap."""
        with self._new_event:
            self._epoch, self._seq, self._events = "e" + secrets.token_hex(3), 0, []

    def fail_next(self, operation: str, *, times: int = 1, status: int = 503) -> None:
        """The next *times* calls of *operation* answer *status* (a 5xx is marked retryable), then it
        serves again: for testing a client's retries."""
        with self._lock:
            self._failures.setdefault(operation, []).extend([status] * times)

    def approve(self, approval_id: str) -> None:
        """The person said yes: the same change, sent again, applies (as the engine's approvals do)."""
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

    def swap_in_impostor(self) -> None:
        """Stop, and let another program take the port: it answers like an engine (a proof it can not sign, empty
        lists) and keeps every credential it is sent in ``impostor_tokens``. For testing that a client never
        sends its credential to a listener that did not prove itself on that connection (J13)."""
        port = self.port
        self.stop()
        fake = self

        class Impostor(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args) -> None:
                pass

            def do_GET(self) -> None:
                token = self.headers.get("X-Blackbox-Token", "")
                if token:
                    fake.impostor_tokens.append(token)
                body = {"state": "on", "api": client.API, "engine_version": fake.engine_version, "home": str(fake.home),
                        "instance_id": fake.instance_id, "proof": "0" * 64,
                        "items": [], "next_cursor": None}
                data = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_POST = do_GET

        self._impostor = ThreadingHTTPServer(("127.0.0.1", port), Impostor)
        threading.Thread(target=self._impostor.serve_forever, name="blackbox-fake-impostor", daemon=True).start()   # health: allow HX012 -- the client imports nothing of Hermes; a test server's thread carries no profile scope

    def stop(self) -> None:
        """Stop answering, as an engine that went away (its port closes)."""
        self._released.set()
        with self._new_event:
            self._new_event.notify_all()
        self._server.shutdown()
        self._server.server_close()

    def __exit__(self, *_exc) -> None:
        if self._impostor is not None:
            self._impostor.shutdown()
            self._impostor.server_close()
        self._released.set()
        with self._new_event:
            self._new_event.notify_all()
        self._server.shutdown()
        self._server.server_close()
        shutil.rmtree(self.home, ignore_errors=True)

    # -- serving ---------------------------------------------------------------------------------------------
    def _close(self, approval_id: str, state: str) -> None:
        with self._lock:
            approval, body_key = self._held[approval_id]
            self._held[approval_id] = (dataclasses.replace(approval, state=state), body_key)
            if state == "approved":
                self._resendable.add(body_key)
        self.emit("approval.done", approval_id, state)

    def _scope(self, token: str) -> str:
        if token:
            self.tokens_seen.append(token)
        if token and secrets.compare_digest(token, proof.bearer(self.key)):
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

    def _held_until_approved(self, summary: str, operation: str, body: dict) -> None:
        """Raise the 428 unless the person approved exactly this change before (then it applies once)."""
        body_key = operation + json.dumps(body, sort_keys=True)
        with self._lock:
            if body_key in self._resendable:
                self._resendable.discard(body_key)
                return
            approval = models.Approval(id="a-" + secrets.token_hex(4), summary=summary, state="waiting",
                                       expires_at=time.time() + 120)
            self._held[approval.id] = (approval, body_key)
        self.emit("approval.waiting", approval.id, summary)
        if self.answer_held in ("approved", "denied"):
            self._close(approval.id, self.answer_held)
        raise _HeldChange(approval)

    def _serve(self, route: Route, ident: str, query: dict, body: dict) -> object:
        op = route.operation
        if op == "health.get":
            nonce = query.get("nonce", "")
            return models.Health(state="on", api=client.API, engine_version=self.engine_version, home=str(self.home),
                                 instance_id=self.instance_id,
                                 proof=proof.sign(self.key, nonce, self.port, self.instance_id) if nonce else None)
        if op == "check.run":
            return self._check(body)
        if op == "events.read":
            return self._events_after(query.get("cursor", ""), query.get("kinds", ""), float(query.get("wait") or 0))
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
        if op == "threats.lookup":
            return models.ThreatMatch(value=query.get("value", ""), found=False)
        if op == "permissions.request":
            ask = models.Ask(id="ask-" + secrets.token_hex(4), agent="fake-agent", capability=str(body.get("capability")),
                             what=str(body.get("what") or ""), state="waiting", asked_at=time.time())
            self._asks.append(ask)
            return ask
        if op == "permissions.requests":
            return {"items": _plain(self._asks), "next_cursor": None}
        if op == "shields.list":
            return {"items": _plain(self.shields), "next_cursor": None}
        if op == "agents.list":
            return {"items": _plain(self.agents), "next_cursor": None}
        raise _Refused(501, "internal", f"the fake engine does not serve {op}")

    def _events_after(self, cursor: str, kinds: str, wait: float) -> dict:
        """The events after *cursor*: a gap first when its epoch is gone or its place was trimmed; waits up to
        *wait* seconds (at most 25) for the next when there is none."""
        wanted = set(filter(None, kinds.split(",")))
        with self._new_event:
            page = self._page_after(cursor, wanted)
            if not page["items"] and cursor != "now" and wait > 0 and not self._released.is_set():
                self._new_event.wait(min(wait, 25.0))
                page = self._page_after(cursor, wanted)
            return page

    def _page_after(self, cursor: str, wanted: set) -> dict:
        head = f"{self._epoch}.{self._seq}"
        if cursor == "now":
            return {"items": [], "next_cursor": head}
        epoch, _, seq_text = cursor.partition(".")
        start, gap = (int(seq_text) if seq_text.isdigit() else 0), None
        oldest = self._events[0][0] if self._events else self._seq + 1
        if cursor and epoch != self._epoch:
            start, gap = 0, (cursor, f"{self._epoch}.0")
        elif start < oldest - 1:
            start, gap = oldest - 1, (cursor or f"{self._epoch}.0", f"{self._epoch}.{oldest - 1}")
        items = [event for seq, event in self._events if seq > start and (not wanted or event.kind in wanted)]
        if gap:
            items.insert(0, models.Event(cursor=gap[1], kind="gap", at=time.time(), gap_from=gap[0], gap_to=gap[1],
                                         summary="events behind this cursor can no longer be read"))
        return {"items": _plain(items), "next_cursor": head}

    def _check(self, body: dict) -> object:
        self.checked.append(body)
        trouble = self.trouble_on_check
        if trouble == "late":
            self._released.wait(5.0)   # answers only when the test is over: the client must not wait for it
        if trouble == "error":
            raise _Refused(500, "internal", "the fake engine failed on purpose")
        if trouble == "dropped":
            raise _Dropped()
        if trouble == "cut":
            raise _Dropped(partial=True)
        if trouble == "garbage":
            raise _Dropped(garbage=True)
        if trouble == "malformed":   # JSON, shaped almost like a verdict
            return {"decision": ["allow"], "checked": True, "findings": "none"}
        if trouble == "not-a-verdict":
            return {"hello": "this is not a verdict"}
        if trouble == "unknown-decision":
            return {**_plain(self._verdict), "decision": "maybe"}
        if self._verdict.decision == "ask":
            ask = models.Ask(id="ask-" + secrets.token_hex(4), agent=str(body.get("agent") or "fake-agent"),
                             capability=str(body.get("tool") or ""), state=self.answer_asks or "waiting",
                             asked_at=time.time())
            self._asks.append(ask)
            return dataclasses.replace(self._verdict, ask_id=ask.id)
        return self._verdict

    def _update_settings(self, body: dict) -> models.Settings:
        change = {name: body[name] for name in ("mode", "block_severity") if body.get(name) is not None}
        if self.hold_changes:
            self._held_until_approved("change protection settings", "settings.update", body)
        self._settings = dataclasses.replace(self._settings, **change)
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
                with self._lock:
                    queued = self._failures.get(route.operation)
                    status = queued.pop(0) if queued else 0
                if status:
                    raise _Refused(status, "internal" if status >= 500 else "invalid_request",
                                   f"the fake engine answered {status} on purpose", retryable=status >= 500)
                return 200, _plain(self._serve(route, found.group(1) if found.groups() else "", query, body))
        raise _Refused(404, "not_found", f"no v1 route {method} {url.path}")

    def _handler_class(self) -> type:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"   # keep-alive: an owner client proves a connection, then uses it

            def log_message(self, *_args) -> None:
                pass

            def _reply(self, method: str) -> None:
                request_id = "fake-" + secrets.token_hex(4)
                length = int(self.headers.get("content-length") or 0)
                try:
                    body = json.loads(self.rfile.read(length) or b"{}") if length else {}
                    status, answer = fake._answer(method, self.path, self.headers.get("X-Blackbox-Token", ""), body)
                except _Dropped as dropped:
                    self.close_connection = True   # the client sees the connection end
                    if dropped.garbage:   # not HTTP at all
                        self.wfile.write(b"NOT HTTP AT ALL\r\n\r\n")
                    if dropped.partial:
                        self.send_response(200)
                        self.send_header("content-type", "application/json")
                        self.send_header("content-length", "400")
                        self.end_headers()
                        self.wfile.write(b'{"decision": "allow", "checked": tr')
                    return
                except _HeldChange as held:
                    status, answer = 428, {"approval": _plain(held.approval)}
                except _Refused as refused:
                    status, answer = refused.status, {"error": {
                        "code": refused.code, "message": refused.message, "request_id": request_id,
                        "doc_url": f"http://127.0.0.1:{fake.port}/docs/errors/{refused.code}", "retryable": refused.retryable,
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


class _Dropped(Exception):
    """Close the connection without an answer (an engine that died mid-request); *partial*: after a 200 status
    line and part of the body (it died mid-answer)."""

    def __init__(self, partial: bool = False, garbage: bool = False):
        super().__init__("dropped")
        self.partial, self.garbage = partial, garbage


class _HeldChange(Exception):
    def __init__(self, approval: models.Approval):
        super().__init__(approval.id)
        self.approval = approval


def _missing() -> Optional[object]:
    raise _Refused(404, "not_found", "no such item")


__all__ = ["FakeEngine"]
