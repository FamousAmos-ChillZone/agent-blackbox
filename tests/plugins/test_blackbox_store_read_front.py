"""The store read front: a write through it is refused, a read answers as the store does (DEC-140).

Root fix under the 2026-12-03 store finding (the node's store takes SPARQL updates on loopback
with no authentication) and the 2026-12-12 E7 bypass: Blackbox's readers ask a query-only front,
so the store's own port can be closed to everyone but the node. The store here is a stand-in on
loopback that answers ``/query`` and records every request it gets, so "refused" means the store
was never asked. Loopback only: no live network.
"""

from __future__ import annotations

import http.client
import http.server
import json
import socket
import threading
import urllib.parse

import pytest

from plugins.blackbox.kernel import store
from plugins.blackbox.ruleset.live.health import LookupHealth
from plugins.blackbox.ruleset.live.lookup import VerifiedLookup
from plugins.blackbox.ruleset.live.scope import VerifiedScope
from plugins.blackbox.sync import read_front
from tests.waiting import wait_until

ROWS = {"head": {"vars": ["s"]}, "results": {"bindings": [
    {"s": {"type": "uri", "value": "urn:threat:1"}},
    {"s": {"type": "literal", "value": "left-pad"}}]}}


class _Store:
    """A loopback stand-in for the node's store: answers every request, records each one."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, bytes]] = []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _any(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                owner.requests.append((self.command, self.path, body))
                answer = json.dumps(ROWS).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/sparql-results+json")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            do_GET = do_POST = do_PUT = do_DELETE = _any

            def log_message(self, *args) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/query"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def writes(self) -> list[tuple[str, str, bytes]]:
        """Every request that was not the front's one allowed relay (a form POST to /query)."""
        return [r for r in self.requests if not (r[0] == "POST" and r[1] == "/query"
                                                 and set(urllib.parse.parse_qs(r[2].decode())) == {"query"})]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def homes(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("BLACKBOX_DKG_HOME", str(tmp_path / "dkg"))
    (tmp_path / "bb").mkdir()
    (tmp_path / "dkg").mkdir()
    return tmp_path


@pytest.fixture
def stand_in():
    backing = _Store()
    yield backing
    backing.close()


@pytest.fixture
def front(stand_in):
    relay = read_front.ReadFront(0, upstream=lambda: stand_in.url)
    relay.start()
    yield relay
    relay.stop()


def _ask(front, method, path, body=b"", headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", front.port, timeout=5)
    sent = {"Host": f"127.0.0.1:{front.port}", **(headers or {})}
    connection.request(method, path, body=body or None, headers=sent)
    response = connection.getresponse()
    return response.status, response.read()


FORM = {"Content-Type": "application/x-www-form-urlencoded"}
WRITE = "INSERT DATA { <urn:x> <urn:y> <urn:z> }"


def test_a_read_through_the_front_answers_the_same_as_the_store(stand_in, front):
    query = "SELECT ?s WHERE { ?s ?p ?o } LIMIT 2"
    direct = store.StoreClient(stand_in.url).select(query)
    through = store.StoreClient(store.front_url(front.port)).select(query)
    assert direct.known and through.known
    assert through.rows == direct.rows == [{"s": "urn:threat:1"}, {"s": '"left-pad"'}]
    status, _ = _ask(front, "GET", "/query?" + urllib.parse.urlencode({"query": query}))
    assert status == 200
    assert stand_in.writes() == []


@pytest.mark.parametrize("method, path, body, headers", [
    ("POST", "/update", urllib.parse.urlencode({"update": WRITE}).encode(), FORM),            # the update endpoint
    ("POST", "/query", urllib.parse.urlencode({"update": WRITE}).encode(), FORM),             # an update field on /query
    ("POST", "/query", urllib.parse.urlencode({"query": "SELECT * {}", "update": WRITE}).encode(), FORM),
    ("POST", "/query", WRITE.encode(), {"Content-Type": "application/sparql-update"}),        # an update body
    ("PUT", "/store?default", b"<urn:x> <urn:y> <urn:z> .", {"Content-Type": "application/n-triples"}),
    ("DELETE", "/store?default", b"", {}),
    ("POST", "/store", b"<urn:x> <urn:y> <urn:z> .", {"Content-Type": "application/n-triples"}),
    ("GET", "/update?" + urllib.parse.urlencode({"update": WRITE}), b"", {}),
    ("POST", "/query?update=x", urllib.parse.urlencode({"query": "SELECT * {}"}).encode(), FORM),
    ("POST", "/", urllib.parse.urlencode({"update": WRITE}).encode(), FORM),
])
def test_a_write_through_the_front_is_refused_and_never_reaches_the_store(stand_in, front, method, path, body, headers):
    status, _ = _ask(front, method, path, body, headers)
    assert 400 <= status < 500, status
    assert stand_in.requests == []


def test_a_request_naming_another_host_is_refused(stand_in, front):
    status, _ = _ask(front, "GET", "/query?query=ASK%7B%7D", headers={"Host": f"evil.example:{front.port}"})
    assert status == 403 and stand_in.requests == []


def test_the_front_starts_again_when_its_listener_stops(stand_in):
    relay = read_front.ReadFront(0, upstream=lambda: stand_in.url)
    stopping = threading.Event()
    runner = threading.Thread(target=relay.run, args=(stopping,), kwargs={"check_every": 0.01}, daemon=True)
    runner.start()
    try:
        wait_until(relay.serving, what="the front listening")
        relay.stop()                                         # the listener dies
        wait_until(relay.serving, what="the front listening again")
        assert store.StoreClient(store.front_url(relay.port)).select("ASK {}").known
    finally:
        stopping.set()
        runner.join(5)


def test_readers_ask_the_front_once_it_is_in_service_and_the_store_until_then(homes):
    status = {"storeUrl": "http://127.0.0.1:7879/query"}
    assert store.reader_url(status) == "http://127.0.0.1:7879/query"      # no front yet: as before
    read_front.enable(7980)
    assert store.reader_url(status) == "http://127.0.0.1:7980/query"
    assert store.reader_url({}) == "http://127.0.0.1:7980/query"          # no quiet return to the store


def test_one_definition_names_the_store_ports_and_the_front_and_they_never_meet(homes):
    (homes / "dkg" / "config.json").write_text(json.dumps({"store": {"backend": "oxigraph-server",
                                                                     "options": {"port": 7879}}}), encoding="utf-8")
    assert store.store_endpoints() == store.StoreEndpoints((7879,), None)
    with pytest.raises(ValueError):
        read_front.enable(7879)                              # a front on the store's own port
    read_front.enable(7980)
    ends = store.store_endpoints()
    assert ends.store_ports == (7879,) and ends.front_port == 7980
    assert ends.front_url == "http://127.0.0.1:7980/query"


def _closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_a_front_that_is_down_is_could_not_tell_and_the_alarm_names_it(homes, tmp_path):
    port = read_front.enable(_closed_port())                 # in service, but nothing listens there
    health = LookupHealth(tmp_path / "lookup.json")
    scope = VerifiedScope(context_graph_id="g", store_url=store.front_url(port),
                          assertion_graphs=frozenset({"urn:g"}))
    lookup = VerifiedLookup(scope, store.StoreClient(scope.store_url, timeout=1.0), health=health)
    answer = lookup.dependencies([("npm", "left-pad", "1.0.0")])
    assert not answer.known                                  # fail-open: could not tell, never a block
    state = health.read()
    assert state.degraded and f"read front on port {port} did not answer" in state.problem()
