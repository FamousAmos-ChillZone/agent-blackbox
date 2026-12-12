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


def test_readers_ask_the_front_once_it_is_in_service_and_the_store_until_then(homes, stand_in):
    from plugins.blackbox.kernel.store import node_identity
    home = _node_home(homes)
    status = {"storeUrl": "http://127.0.0.1:7879/query"}
    assert store.reader_url(status) == "http://127.0.0.1:7879/query"      # no front yet: as before
    relay = read_front.ReadFront(0, upstream=lambda: stand_in.url, identity=lambda: node_identity(home))
    relay.start()
    try:
        read_front.enable(relay.port)
        assert store.reader_url(status) == store.front_url(relay.port)
        assert store.reader_url({}) == store.front_url(relay.port)          # no quiet return to the store
    finally:
        relay.stop()
    down = store.reader_endpoint(status)                                    # the front stopped: no endpoint, a reason
    assert down.url == "" and "did not answer" in down.problem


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


# ---------------------------------------------- review fixes (Theo, 2026-12-12, on 7ac1945e8b)


@pytest.mark.parametrize("query", [
    "SELECT * WHERE { SERVICE <http://127.0.0.1:1/x> { ?s ?p ?o } }",
    "select * where { service silent <http://127.0.0.1:1/x> { ?s ?p ?o } }",
    "SELECT * WHERE { ?a ?b ?c .SERVICE ?where { ?s ?p ?o } }",
    "SELECT * WHERE {\n  Service\t<http://127.0.0.1:1/x> { ?s ?p ?o } }",
])
def test_a_federated_query_is_refused_and_never_reaches_the_store(stand_in, front, query):
    """SERVICE makes the store fetch a URL of the asker's choosing; no Blackbox reader uses it."""
    status, _ = _ask(front, "POST", "/query", urllib.parse.urlencode({"query": query}).encode(), FORM)
    assert status == 400 and stand_in.requests == []


@pytest.mark.parametrize("query", [
    'SELECT ?t WHERE { ?t <urn:defender:p:package> "service" }',
    "SELECT ?service WHERE { ?service ?p <urn:service> }",
    "SELECT ?t WHERE { ?t ?p ?o } # SERVICE in a comment\n",
    "PREFIX ex: <urn:x:> SELECT ?t WHERE { ?t ex:service ?o }",
])
def test_the_word_service_inside_a_value_a_name_or_a_comment_still_passes(stand_in, front, query):
    status, _ = _ask(front, "POST", "/query", urllib.parse.urlencode({"query": query}).encode(), FORM)
    assert status == 200 and len(stand_in.requests) == 1


def test_an_answer_past_the_cap_is_cut_and_never_reads_as_whole(stand_in, front, monkeypatch):
    from plugins.blackbox.sync.read_front import server
    monkeypatch.setattr(server, "MAX_ANSWER_BYTES", 64)                 # ROWS is larger than this
    answer = store.StoreClient(store.front_url(front.port)).select("SELECT ?s WHERE { ?s ?p ?o }")
    assert not answer.known


def test_requests_past_the_concurrency_cap_are_turned_away_at_once(monkeypatch):
    from plugins.blackbox.sync.read_front import server
    monkeypatch.setattr(server, "MAX_CONNECTIONS", 2)
    release = threading.Event()
    slow = _Store()
    original = slow.server.RequestHandlerClass._any

    def held(handler):
        release.wait(10)
        original(handler)
    slow.server.RequestHandlerClass.do_POST = held
    relay = read_front.ReadFront(0, upstream=lambda: slow.url)
    relay.start()
    try:
        waiting = [threading.Thread(target=store.StoreClient(store.front_url(relay.port), timeout=10).select,
                                    args=("ASK {}",), daemon=True) for _ in range(2)]
        for thread in waiting:
            thread.start()
        wait_until(lambda: relay.active() == 2, what="two relays in flight")
        status, _ = _ask(relay, "POST", "/query", urllib.parse.urlencode({"query": "ASK {}"}).encode(), FORM)
        assert status == 503
    finally:
        release.set()
        relay.stop()
        slow.close()


def test_the_relay_gives_up_just_after_the_longest_reader_does():
    from plugins.blackbox.ruleset.fetching import STORE_LANE_TIMEOUT_SECONDS
    from plugins.blackbox.ruleset.live import asset_facts, browse, network_lists
    from plugins.blackbox.sync.read_front import server
    longest = max(STORE_LANE_TIMEOUT_SECONDS, asset_facts.QUERY_TIMEOUT_SECONDS, browse.BROWSE_TIMEOUT_SECONDS,
                  network_lists.QUERY_TIMEOUT_SECONDS, store.LOOKUP_TIMEOUT_SECONDS)
    assert longest < server.UPSTREAM_TIMEOUT_SECONDS <= longest + 10


def test_a_store_that_never_answers_is_a_gateway_timeout(stand_in, monkeypatch):
    from plugins.blackbox.sync.read_front import server
    monkeypatch.setattr(server, "UPSTREAM_TIMEOUT_SECONDS", 0.3)
    hung = threading.Event()
    stand_in.server.RequestHandlerClass.do_POST = lambda handler: hung.wait(5)
    relay = read_front.ReadFront(0, upstream=lambda: stand_in.url)
    relay.start()
    try:
        status, _ = _ask(relay, "POST", "/query", urllib.parse.urlencode({"query": "ASK {}"}).encode(), FORM)
        assert status in (502, 504)
    finally:
        hung.set()
        relay.stop()


def _node_home(homes, token="node-token-1"):
    (homes / "dkg" / "auth.token").write_text(token, encoding="utf-8")
    return homes / "dkg"


def test_a_record_that_is_a_link_or_writable_by_others_is_not_believed(homes):
    read_front.enable(7980)
    record = homes / "bb" / store.READ_FRONT_RECORD
    assert store.read_front_port() == 7980
    record.chmod(0o622)
    assert store.read_front_port() is None                    # writable by group / others
    record.chmod(0o600)
    elsewhere = homes / "planted.json"
    elsewhere.write_text(json.dumps({"port": 7981}), encoding="utf-8")
    elsewhere.chmod(0o600)
    record.unlink()
    record.symlink_to(elsewhere)
    assert store.read_front_port() is None                    # a link is never followed


def test_readers_ask_only_a_front_that_proves_it_serves_this_node(homes, stand_in):
    from plugins.blackbox.kernel.store import node_identity
    home = _node_home(homes)
    ours = read_front.ReadFront(0, upstream=lambda: stand_in.url, identity=lambda: node_identity(home))
    other = read_front.ReadFront(0, upstream=lambda: stand_in.url, identity=lambda: "0123456789abcdef")
    ours.start()
    other.start()
    try:
        read_front.enable(ours.port)
        assert store.reader_endpoint({}).url == store.front_url(ours.port)
        read_front.enable(other.port)
        refused = store.reader_endpoint({"storeUrl": "http://127.0.0.1:7879/query"})
        assert refused.url == "" and "not this node" in refused.problem
    finally:
        ours.stop()
        other.stop()


def test_a_front_that_is_expected_but_has_no_record_is_an_alarm_never_the_store(homes):
    read_front.enable(_closed_port())
    (homes / "bb" / store.READ_FRONT_RECORD).unlink()          # the record removed; the install mark stays
    endpoint = store.reader_endpoint({"storeUrl": "http://127.0.0.1:7879/query"})
    assert endpoint.url == "" and "record is missing" in endpoint.problem


def test_the_refresh_raises_the_lookup_alarm_when_the_front_cannot_be_used(homes, tmp_path, monkeypatch):
    from plugins.blackbox.ruleset import live
    from plugins.blackbox.ruleset.live import health
    fresh = LookupHealth(tmp_path / "lookup.json")
    monkeypatch.setattr(health, "HEALTH", fresh)
    read_front.enable(_closed_port())
    (homes / "bb" / store.READ_FRONT_RECORD).unlink()

    class _Node:
        def status(self, timeout=None):
            return {"storeUrl": "http://127.0.0.1:7879/query"}
    scope = live.refresh_scope(_Node(), "g", previous=live.VerifiedScope(store_url="http://127.0.0.1:7879/query"),
                               confirmed=[], suppressed=[], revoked=[])
    assert scope.store_url == "" and fresh.read().degraded and "read front" in fresh.read().problem()


def test_a_keyword_spelled_with_a_codepoint_escape_is_refused(stand_in, front):
    query = "SELECT * WHERE { \\u0053ERVICE <http://127.0.0.1:1/x> { ?s ?p ?o } }"
    status, _ = _ask(front, "POST", "/query", urllib.parse.urlencode({"query": query}).encode(), FORM)
    assert status == 400 and stand_in.requests == []
