"""How the ``FakeEngine`` answers on the wire (split from the package entry by the size alarm): its request handler
(``handler_class``), the refusals and held changes its routes raise, and a record as the JSON it sends.

Usage (inside :mod:`blackbox.testing` only)::

    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_class(fake))   # fake._answer(method, path, token, body)
    raise Refused(404, "not_found", "no such item")
"""

from __future__ import annotations

import dataclasses
import json
import secrets
from http.server import BaseHTTPRequestHandler
from typing import Optional

from .. import models

RETRY_AFTER = "Retry-After"


def plain(record: object) -> object:
    """A record as JSON (its ``extra`` left out)."""
    if dataclasses.is_dataclass(record):
        return {item.name: plain(getattr(record, item.name)) for item in dataclasses.fields(record)
                if item.name != "extra"}
    if isinstance(record, (list, tuple)):
        return [plain(item) for item in record]
    if isinstance(record, dict):
        return {key: plain(value) for key, value in record.items()}
    return record


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str, *, retryable: bool = False,
                 retry_after: Optional[int] = None):
        super().__init__(message)
        self.status, self.code, self.message, self.retryable = status, code, message, retryable
        #: Seconds sent as the answer's Retry-After (None: no header).
        self.retry_after = retry_after


class Dropped(Exception):
    """Close the connection without an answer (an engine that died mid-request); *partial*: after a 200 status
    line and part of the body (it died mid-answer)."""

    def __init__(self, partial: bool = False, garbage: bool = False):
        super().__init__("dropped")
        self.partial, self.garbage = partial, garbage


class HeldChange(Exception):
    def __init__(self, approval: models.Approval):
        super().__init__(approval.id)
        self.approval = approval


class FakeHandler(BaseHTTPRequestHandler):
    """One request to a FakeEngine (its class attribute *fake*): answered by ``fake._answer``, a refusal as the
    error envelope, a held change as 428, a dropped one as a connection that ends."""

    fake = None   # set per engine by handler_class
    protocol_version = "HTTP/1.1"   # keep-alive: an owner client proves a connection, then uses it

    def log_message(self, *_args) -> None:
        pass

    def _reply(self, method: str) -> None:
        request_id, extra = "fake-" + secrets.token_hex(4), {}
        self.fake.clients.append(str(self.headers.get("Blackbox-Client") or ""))
        length = int(self.headers.get("content-length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
            status, answer = self.fake._answer(method, self.path, self.headers.get("X-Blackbox-Token", ""), body)
        except Dropped as dropped:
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
        except HeldChange as held:
            status, answer = 428, {"approval": plain(held.approval)}
        except Refused as refused:
            if refused.retry_after is not None:
                extra[RETRY_AFTER] = str(refused.retry_after)
            status, answer = refused.status, {"error": {
                "code": refused.code, "message": refused.message, "request_id": request_id,
                "doc_url": f"http://127.0.0.1:{self.fake.port}/docs/errors/{refused.code}", "retryable": refused.retryable,
                "details": {}}}
        data = json.dumps(answer).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.send_header("X-Request-Id", request_id)
        for name, value in extra.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self._reply("GET")

    def do_POST(self) -> None:
        self._reply("POST")


def handler_class(fake) -> type:
    """The request handler class of *fake*'s HTTP server (:class:`FakeHandler` bound to it)."""
    return type("Handler", (FakeHandler,), {"fake": fake})


__all__ = ["Dropped", "FakeHandler", "HeldChange", "Refused", "handler_class", "plain"]
