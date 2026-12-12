"""The read front's relay and its supervision (DEC-140).

:class:`ReadFront` listens on a loopback port, judges each request (:mod:`.policy`) and relays an
allowed query to the store's query endpoint as one form ``query=`` POST, answering with the
store's status, content type and body. It never sends anything to any other store route.

:meth:`ReadFront.run` is the supervision: it serves until told to stop, and when the listener
fails (it cannot bind, or serving raises) it logs a WARNING and starts it again after a back-off
(:data:`RESTART_FIRST_SECONDS` doubling to :data:`RESTART_MAX_SECONDS`). WHY in-process: the front
runs as its own process under the node's service user (the installer registers it, see
``kernel.store.HANDOFFS``); the service manager restarts the process, this restarts the listener.

Threads, not an executor (LES-PENDING-e2d16b): requests are served on daemon threads
(``ThreadingHTTPServer``), so a request stuck on a slow store never holds the process's exit.

Where the store is: *upstream* is asked for the store's query URL (the loopback URL the node
reports in ``GET /api/status``); the answer is kept :data:`UPSTREAM_REFRESH_SECONDS` and asked
again at once after a relay that could not reach it (a node restart may move nothing, or the port).

Usage::

    front = ReadFront(port, upstream=lambda: store.loopback_store_url(client.status()))
    front.run(stop_event)          # blocks; or front.start() / front.stop() around a test
"""

from __future__ import annotations

import http.server
import logging
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Optional

from ...kernel import local_http, store
from . import policy

logger = logging.getLogger(__name__)

#: The longest the front waits for the store. Above every reader's own timeout (the longest lane
#: asks for 30 s): the reader gives up first and says "could not tell", the front never does.
UPSTREAM_TIMEOUT_SECONDS = 120.0
#: How long the store URL the node reported is reused before asking again.
UPSTREAM_REFRESH_SECONDS = 30.0
RESTART_FIRST_SECONDS = 1.0
RESTART_MAX_SECONDS = 30.0


class _Upstream:
    """The store's query URL, asked of *resolve* and kept for a while (see the module doc)."""

    def __init__(self, resolve: Callable[[], str], front_port: int) -> None:
        self._resolve = resolve
        self.front_port = front_port   # set again once the listener knows its port
        self._lock = threading.Lock()
        self._url = ""
        self._at = 0.0

    def url(self) -> str:
        with self._lock:
            if not self._url or time.monotonic() - self._at >= UPSTREAM_REFRESH_SECONDS:
                self._url, self._at = self._checked(self._resolve()), time.monotonic()
            return self._url

    def forget(self) -> None:
        with self._lock:
            self._url = ""

    def _checked(self, url: str) -> str:
        """*url* when it is a loopback store that is not this front (a front relaying to itself
        would loop), else ""."""
        if not url or not local_http.is_loopback_url(url):
            return ""
        return "" if urllib.parse.urlsplit(url).port == self.front_port else url


def _handler_class(front: ReadFront) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "blackbox-read-front"
        sys_version = ""

        def do_GET(self) -> None:   # the stdlib's handler names
            self._answer(b"")

        def do_POST(self) -> None:
            length = policy.body_length(self.headers)
            if length is None:
                self._send(411, b"a POST to the read front needs a Content-Length\n")
                return
            if length > policy.MAX_BODY_BYTES:
                self._send(413, b"the query is larger than the read front takes\n")
                return
            self._answer(self.rfile.read(length))

        def _refuse_method(self) -> None:
            self._send(405, b"the read front answers only GET and POST\n")

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _refuse_method

        def _answer(self, body: bytes) -> None:
            verdict = policy.judge(self.command, self.path, self.headers, body, front.port)
            if verdict.refused:
                self._send(verdict.status, (verdict.reason + "\n").encode("utf-8"))
                return
            status, kind, answer = front.relay(verdict.query, str(self.headers.get("Accept") or ""))
            self._send(status, answer, kind)

        def _send(self, status: int, body: bytes, kind: str = "text/plain; charset=utf-8") -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:   # the stdlib's signature
            logger.debug("blackbox read front: " + format, *args)   # queries carry what the agent does: never at INFO

    return Handler


class ReadFront:
    """A query-only relay to the node's store on ``127.0.0.1:<port>`` (port 0: any free one, for
    tests; :attr:`port` is the bound port once started)."""

    def __init__(self, port: int, upstream: Callable[[], str]) -> None:
        self.port = int(port)
        self._upstream = _Upstream(upstream, self.port)
        self._server: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    # -- relay ---------------------------------------------------------------------------------

    def relay(self, query: str, accept: str) -> tuple[int, str, bytes]:
        """``(status, content type, body)`` of the store's answer to *query*; 502 when the store
        could not be asked."""
        url = self._upstream.url()
        if not url:
            return 502, "text/plain; charset=utf-8", b"the node reports no local store\n"
        request = urllib.request.Request(
            url, data=urllib.parse.urlencode({"query": query}).encode("utf-8"), method="POST",
            headers={"Content-Type": policy.FORM, "Accept": accept or "application/sparql-results+json"})
        try:
            with local_http.open_direct(request, timeout=UPSTREAM_TIMEOUT_SECONDS) as response:
                return response.status, str(response.headers.get("Content-Type") or ""), response.read()
        except urllib.error.HTTPError as exc:   # the store's own refusal (a bad query, an update spelled as one)
            return exc.code, str(exc.headers.get("Content-Type") or "text/plain"), exc.read(64 * 1024)
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            self._upstream.forget()
            logger.debug("blackbox read front: store not reached: %s", exc)
            return 502, "text/plain; charset=utf-8", b"the store did not answer\n"

    # -- listener ------------------------------------------------------------------------------

    def start(self) -> None:
        """Bind and serve on a daemon thread. Raises ``OSError`` when the port cannot be bound."""
        server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), _handler_class(self))
        server.daemon_threads = True
        self.port = server.server_address[1]
        self._upstream.front_port = self.port
        self._server = server
        # A bare Thread on purpose: the front carries no profile credentials (the store has no auth,
        # the node's status route is public), and it runs as its own process, not in a profile.
        self._thread = threading.Thread(target=server.serve_forever, name="blackbox-read-front", daemon=True)
        self._thread.start()

    def serving(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.shutdown()
            server.server_close()

    def run(self, stopping: threading.Event, *, check_every: float = 1.0) -> None:
        """Serve until *stopping* is set, starting the listener again whenever it is down."""
        pause = RESTART_FIRST_SECONDS
        while not stopping.is_set():
            if not self.serving():
                try:
                    self.stop()
                    self.start()
                    logger.info("blackbox: the store read front listens on 127.0.0.1:%d", self.port)
                    pause = RESTART_FIRST_SECONDS
                except OSError as exc:
                    logger.warning("blackbox: the store read front could not listen on port %d (%s); "
                                   "trying again in %.0f s — lookups say 'could not tell' meanwhile",
                                   self.port, exc, pause)
                    stopping.wait(pause)
                    pause = min(RESTART_MAX_SECONDS, pause * 2)
                    continue
            stopping.wait(check_every)
        self.stop()
