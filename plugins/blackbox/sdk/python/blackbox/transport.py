"""The one way the client sends a request: HTTP to loopback, no proxy, no redirect, bounded answers.

Usage::

    wire = Transport("127.0.0.1", 9700, timeout=5.0)
    answer = wire.send("GET", "/api/v1/health", query={"nonce": n})
    answer.status, answer.body, answer.request_id

``send`` raises :class:`errors.EngineNotRunning` when nothing listens (the connection is refused),
:class:`errors.EngineTimeout` when the engine was reached and did not answer in time,
:class:`errors.EngineConnectionLost` when the connection ended without a whole answer, and the typed error for any error status — except
428 (a change held for the person), which is returned so the caller can build a held result.

WHY loopback only and no proxy (design §3.2, §4.5): the engine binds 127.0.0.1 and nothing else, and
the owner key must never leave the machine. A host that is not loopback is a programming error
(``ValueError``), never a request. ``HTTP_PROXY`` and friends are ignored: a proxy would see the key.
"""

from __future__ import annotations

import errno
import http.client
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Mapping, Optional
from urllib.parse import urlencode

from . import errors

#: The hosts the client may ever ask.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
#: The most bytes of one answer the client reads (a contract answer is small; a list is paged).
MAX_ANSWER_BYTES = 4 * 1024 * 1024
#: The status of a change the engine holds for the person (returned, never raised).
HELD = 428
#: The header the owner key travels in (the engine's browser boundary reads the same one).
TOKEN_HEADER = "X-Blackbox-Token"
REQUEST_ID_HEADER = "X-Request-Id"
#: Connect errors that mean nothing can be reached on the port (as good as refused).
_UNREACHABLE = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EADDRNOTAVAIL})


@dataclass(frozen=True)
class Answer:
    """One answer: its HTTP status, its decoded JSON body (``{}`` when empty) and its request id."""

    status: int
    body: object = field(default_factory=dict)
    request_id: str = ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):   # never follow: a redirect could lead off loopback
        return None


class Transport:
    """Sends requests to one loopback port. Holds no credential: the caller passes the token per call."""

    def __init__(self, host: str, port: int, *, timeout: float = 5.0):
        if host not in LOOPBACK_HOSTS:
            raise ValueError(f"the engine is reached on loopback only, not {host!r}")
        if not 0 < int(port) < 65536:
            raise ValueError(f"not a port: {port!r}")
        self.host, self.port, self.timeout = host, int(port), timeout
        name = f"[{host}]" if ":" in host else host
        self.base_url = f"http://{name}:{self.port}"
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def send(self, method: str, path: str, *, query: Optional[Mapping[str, str]] = None,
             body: object = None, token: str = "", timeout: Optional[float] = None) -> Answer:
        """Send one request and return its :class:`Answer`; raise the typed error for a failure."""
        url = self.base_url + path + ("?" + urlencode(dict(query)) if query else "")
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if token:
            request.add_header(TOKEN_HEADER, token)
        try:
            with self._opener.open(request, timeout=timeout or self.timeout) as response:
                return self._answer(response.status, response.read(MAX_ANSWER_BYTES + 1), response.headers)
        except urllib.error.HTTPError as failure:
            with failure:
                answer = self._answer(failure.code, failure.read(MAX_ANSWER_BYTES + 1), failure.headers)
            if answer.status == HELD:
                return answer
            raise errors.from_answer(answer.status, answer.body, base_url=self.base_url,
                                     request_id=answer.request_id) from None
        except TimeoutError as late:   # socket.timeout is TimeoutError
            raise errors.EngineTimeout(f"the engine on port {self.port} did not answer in time") from late
        except urllib.error.URLError as failure:
            raise self._failure(failure.reason) from None
        except OSError as failure:   # after the connection was open: a reset, a hang-up, a cut answer
            raise self._failure(failure) from None
        except http.client.HTTPException as failure:   # not HTTP, or a cut body: the engine was reached (BB-109)
            raise errors.EngineConnectionLost(f"the engine on port {self.port} gave no proper answer "
                                              f"({type(failure).__name__})") from None

    def _failure(self, reason: object) -> errors.EngineUnavailable:
        """The typed error for a connection failure. Only a REFUSED connection (or no route to the host) is
        "not running"; anything after the engine took the connection is lost or late (BB-109)."""
        if isinstance(reason, TimeoutError):
            return errors.EngineTimeout(f"the engine on port {self.port} did not answer in time")
        if isinstance(reason, (ConnectionRefusedError, FileNotFoundError)) or getattr(reason, "errno", None) in _UNREACHABLE:
            return errors.EngineNotRunning(f"nothing answers on port {self.port}")
        return errors.EngineConnectionLost(f"the connection to the engine on port {self.port} ended without an answer "
                                           f"({type(reason).__name__})")

    def _answer(self, status: int, raw: bytes, headers) -> Answer:
        request_id = str(headers.get(REQUEST_ID_HEADER, "") if headers else "")
        if len(raw) > MAX_ANSWER_BYTES:
            raise errors.EngineError("the engine's answer is larger than the client reads", status=status,
                                     request_id=request_id, doc_url=self.base_url + errors.DOC_PATH + "internal")
        try:
            body = json.loads(raw.decode("utf-8")) if raw.strip() else {}
        except (UnicodeDecodeError, ValueError, RecursionError):   # RecursionError: JSON nested too deep to read
            body = {}
            if status < 400:
                raise errors.EngineError("the engine's answer is not JSON", status=status, request_id=request_id,
                                         doc_url=self.base_url + errors.DOC_PATH + "internal") from None
        return Answer(status, body, request_id)


__all__ = ["HELD", "LOOPBACK_HOSTS", "MAX_ANSWER_BYTES", "TOKEN_HEADER", "Answer", "Transport"]
