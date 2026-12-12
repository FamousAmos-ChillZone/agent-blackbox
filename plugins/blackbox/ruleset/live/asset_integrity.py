"""Each verified asset's content fingerprint: recorded at its first read, re-checked every refresh.

WHY (security finding 2026-12-12, live lookup trusts verified assets by graph name): the scope trusts a
verified asset by its graph NAME, and the facts read at first sight (:mod:`.asset_facts`) were never
compared with the store again. A program that writes the node's store could cut a verified rule out
(the package then reads clean) or write one into a BLOCK or undecided asset (served as a verified
block). A confirmed asset is anchored on chain and never changes, so any change to its triples in the
local store is tampering or damage, never news.

The fingerprint is ``"<triples>:<hash sum>"``: how many triples the asset's graph holds, and the sum
over them of a 24-bit number taken from each triple's MD5 — order-free, so the store can compute it
in one aggregate. Deleting, adding or changing any triple changes it. It is a tamper ALARM, not a
proof: a writer who knows the method can search for a filler triple that restores the sum (24 bits
plus the count); the root fix is closing the store's port to everyone but the node (DEC-140).

A reading is believed only once a second, later reading agrees (``pending`` until then): the
node's listing can name an asset while its triples are still landing, and a half-arrived asset
taken as its content would be mistrusted for good. A store rebuild (``blackbox sync
--rebuild-store``) calls :func:`forget_fingerprints`, so the new copy is read afresh.

Cost (LES-184/186): one query per :data:`BATCH` assets (:data:`FINGERPRINT_QUERY`), bound to their
graphs by VALUES, never a whole-store aggregate; a per-refresh :data:`BUDGET_SECONDS`, assets checked
longest ago first, so a slow store spreads the round over refreshes. A batch that times out is
asked again one asset at a time; an asset that times out alone backs off
(:data:`BACKOFF_FIRST_SECONDS` doubling to :data:`BACKOFF_MAX_SECONDS`), so one slow asset neither
holds the others back nor puts a 20 s query on the node every refresh. A store that does not answer
at all ends the round. Its cost on a real store copy, with the read-front hop, is a release gate
(timed by the DKG node specialist).

Detection window (a security bound, LES-141): the check runs with the ruleset refresh, at most the
sync interval apart (``sync_interval``, at least 1 h), so a change is caught within one interval
while the 60 s budget covers every asset, later when a round spreads over refreshes or an asset
backs off. DEC-146 records why it rides the refresh rather than a faster schedule of its own.

An asset whose fingerprint no longer matches is CHANGED: its rows are never served, every lookup
answers could-not-tell while one is in scope (a cut rule leaves no row to notice), the lookup health
alarm says so, and the refresh asks the node for a fresh catch-up (at most once per
:data:`REFETCH_MIN_SECONDS`). When the store matches again the asset is trusted again.

Usage::

    facts, changed, refetch_at = after_refresh(client, graph_id, store, facts, scope_graphs,
                                               previous.changed_assets, previous.refetch_at)   # the refresh
    changed_assets(facts, scope_graphs)               # graphs not to believe
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import replace
from typing import Iterable, Mapping, Optional

from ...kernel import constants, sparql_text
from ...kernel.bounded_files import atomic_write, read_small_text
from ...kernel.dkg_client import DkgClient, DkgError, extract_binding
from ...kernel.store import StoreClient
from . import health
from .asset_facts import AssetFacts

logger = logging.getLogger(__name__)

#: The query's name, for timing on a real store (it is the only query this module sends).
FINGERPRINT_QUERY = "asset-content-fingerprint"
#: Assets per query, seconds each query may take, the pause between queries and the
#: seconds one refresh spends here (the rest waits for the next refresh).
BATCH = 20
QUERY_TIMEOUT_SECONDS = 20.0
PAUSE_SECONDS = 0.2
BUDGET_SECONDS = 60.0
#: The least time between two catch-ups asked because an asset changed: a writer who keeps
#: changing assets must not keep the node re-downloading.
REFETCH_MIN_SECONDS = 6 * 3600.0
#: The back-off for an asset whose fingerprint read timed out on its own: two refreshes at the
#: shortest sync interval, doubling to a day.
BACKOFF_FIRST_SECONDS = 2 * 3600.0
BACKOFF_MAX_SECONDS = 24 * 3600.0
#: The stamp a store rebuild leaves (in Blackbox's home): fingerprints read before it are forgotten.
RESET_STAMP = "verified-asset-fingerprints-reset.json"
#: What the store gives for an asset graph that holds nothing (no row comes back for it).
EMPTY = "0:0"
#: The store client's reason for a query that ran past its timeout.
_TIMEOUT = "timeout"
#: Hex digits of each triple's MD5 summed (24 bits: a 100k-triple asset sums under 2^41).
_DIGITS = 6
_HEX = "0123456789abcdef"


def fingerprint_sparql(batch: list[str]) -> str:
    """:data:`FINGERPRINT_QUERY` for *batch*: ``?g ?n ?h`` per asset graph. A graph name that
    cannot be written as ``<iri>`` is left out (it then reads as not answered)."""
    values = " ".join(filter(None, map(sparql_text.sparql_iri, batch)))
    digits = " + ".join(f'STRLEN(STRBEFORE("{_HEX}", SUBSTR(?h, {index + 1}, 1))) * {16 ** (_DIGITS - 1 - index)}'
                        for index in range(_DIGITS))
    return (f"SELECT ?g (COUNT(*) AS ?n) (SUM(COALESCE({digits}, 0)) AS ?s) WHERE {{ VALUES ?g {{ {values} }} "
            f"GRAPH ?g {{ ?t ?p ?o . }} "
            f'BIND(MD5(CONCAT(STR(?t), " ", STR(?p), " ", STR(?o))) AS ?h) }} GROUP BY ?g')


def after_refresh(client: DkgClient, context_graph_id: str, store: Optional[StoreClient],
                  facts: Mapping[str, AssetFacts], graphs: frozenset[str], changed_before: frozenset[str],
                  refetch_at: float) -> tuple[dict[str, AssetFacts], frozenset[str], float]:
    """The refresh's step: (*facts* with fingerprints compared, the changed assets, the scope's next
    ``refetch_at``). While an asset is changed the lookup alarm is raised and, when one newly
    changed, the node is asked for a fresh catch-up (rate-limited); when every asset matches again
    the alarm ends at once, not at the lookup breaker's next probe."""
    checked = recheck(store, facts, graphs)
    changed = changed_assets(checked, graphs)
    if not changed:
        if changed_before:
            health.HEALTH.record(True)
        return checked, changed, refetch_at
    health.HEALTH.record(False, changed_reason(changed))
    now = time.time()
    if not refetch_due(changed, changed_before, refetch_at, now):
        return checked, changed, refetch_at
    try:
        client.subscribe_context_graph(context_graph_id)   # a subscribe starts the node's catch-up job
        logger.warning("blackbox: asked the node to catch %s up again (%d changed asset(s))", context_graph_id, len(changed))
    except DkgError as exc:
        logger.warning("blackbox: could not ask the node to catch %s up again: %s", context_graph_id, exc)
    return checked, changed, now


def recheck(store: Optional[StoreClient], facts: Mapping[str, AssetFacts], graphs: Iterable[str], *,
            now: Optional[float] = None, budget_seconds: float = BUDGET_SECONDS) -> dict[str, AssetFacts]:
    """*facts* with the in-scope assets' fingerprints read: a first reading pending, believed on a
    second equal one, compared once believed (``changed`` set to what the store holds now, or
    cleared when it matches again). Assets checked longest ago go first, those that timed out
    before one at a time and only once their back-off is over (module doc)."""
    reset = reset_at()
    checked = {graph: _forgotten(fact) if fact.checked_at <= reset else fact for graph, fact in facts.items()}
    if store is None:
        return checked
    now = time.time() if now is None else now
    deadline = time.monotonic() + budget_seconds
    for index, batch in enumerate(_batches(checked, graphs, now)):
        if time.monotonic() >= deadline:
            logger.info("blackbox: verified asset fingerprints — the rest wait for the next refresh")
            break
        if index:
            time.sleep(PAUSE_SECONDS)   # between queries, so the node's own queries run in the gaps
        read, reason = _read(store, batch)
        if read is None and reason != _TIMEOUT:
            break                       # the store is not answering at all: nothing to learn this round
        for graph in batch:
            checked[graph] = _judged(graph, checked[graph], read.get(graph, EMPTY), now) if read is not None \
                else _backed_off(checked[graph], alone=len(batch) == 1, now=now)
    return checked


def _batches(facts: Mapping[str, AssetFacts], graphs: Iterable[str], now: float) -> list[list[str]]:
    """This round's queries: assets never slow in batches of :data:`BATCH`, then each asset that
    timed out before on its own; assets still backing off are left out."""
    due = sorted((graph for graph in graphs if graph in facts and facts[graph].retry_at <= now),
                 key=lambda graph: (facts[graph].checked_at, graph))
    plain = [graph for graph in due if not facts[graph].check_failures]
    alone = [[graph] for graph in due if facts[graph].check_failures]
    return [plain[start:start + BATCH] for start in range(0, len(plain), BATCH)] + alone


def _backed_off(fact: AssetFacts, *, alone: bool, now: float) -> AssetFacts:
    """*fact* after a fingerprint read that timed out: asked alone next round; and when it was
    already alone, not before its back-off is over."""
    if not alone:
        return replace(fact, check_failures=max(1, fact.check_failures))
    failures = fact.check_failures + 1
    wait = min(BACKOFF_MAX_SECONDS, BACKOFF_FIRST_SECONDS * 2 ** (failures - 2)) if failures > 1 else BACKOFF_FIRST_SECONDS
    return replace(fact, check_failures=failures, retry_at=now + wait)


def _forgotten(fact: AssetFacts) -> AssetFacts:
    """*fact* with its fingerprint readings dropped (a store rebuild came after them)."""
    if not (fact.fingerprint or fact.pending or fact.changed or fact.check_failures):
        return fact
    return replace(fact, fingerprint="", pending="", changed="", check_failures=0, retry_at=0.0)


def forget_fingerprints(now: Optional[float] = None) -> None:
    """Forget every saved fingerprint (the store was rebuilt: its copy is new). Takes effect at the
    next refresh, which reads every asset afresh."""
    atomic_write(constants.blackbox_home() / RESET_STAMP, json.dumps({"at": time.time() if now is None else now}))


def reset_at() -> float:
    """Epoch seconds of the last :func:`forget_fingerprints` (0.0 = never)."""
    text = read_small_text(str(constants.blackbox_home() / RESET_STAMP), 4096, nofollow=True)
    try:
        return float((json.loads(text or "{}") or {}).get("at") or 0.0)
    except (ValueError, TypeError, AttributeError):
        return 0.0


def changed_assets(facts: Mapping[str, AssetFacts], graphs: Iterable[str]) -> frozenset[str]:
    """The assets among *graphs* whose content no longer matches their fingerprint."""
    return frozenset(graph for graph in graphs if (fact := facts.get(graph)) is not None and fact.changed)


def changed_reason(changed: frozenset[str]) -> str:
    """The lookup's could-not-tell reason (and the health alarm's text) while *changed* is not empty."""
    return (f"{len(changed)} verified asset(s) changed in the local store since they were first read "
            f"(not believed until the node's copy matches again; the node was asked to catch up)")


def refetch_due(changed_now: frozenset[str], changed_before: frozenset[str], last_refetch_at: float,
                now: float) -> bool:
    """True when the refresh should ask the node for a catch-up: an asset changed that was not
    changed before, and the last such request is :data:`REFETCH_MIN_SECONDS` old."""
    return bool(changed_now - changed_before) and now - last_refetch_at >= REFETCH_MIN_SECONDS


def _judged(graph: str, fact: AssetFacts, fingerprint: str, now: float) -> AssetFacts:
    fact = replace(fact, check_failures=0, retry_at=0.0)
    if not fact.fingerprint:
        # Not believed yet: an asset that holds nothing is not even pending, and a reading is
        # believed only when the next one agrees (a half-arrived asset reads differently each time).
        if fingerprint == EMPTY:
            return fact
        if fingerprint == fact.pending:
            return replace(fact, fingerprint=fingerprint, pending="", checked_at=now, changed="")
        return replace(fact, pending=fingerprint, checked_at=now)
    if fingerprint == fact.fingerprint:
        if fact.changed:
            logger.warning("blackbox: verified asset %s matches its fingerprint again; trusted again", graph)
        return replace(fact, checked_at=now, changed="")
    if fingerprint != fact.changed:
        logger.error("blackbox: SECURITY verified asset %s changed in the local store (recorded %s, now %s); "
                     "its rules are not believed", graph, fact.fingerprint, fingerprint)
    return replace(fact, checked_at=now, changed=fingerprint)


def _read(store: StoreClient, batch: list[str]) -> tuple[Optional[dict[str, str]], str]:
    """(asset graph → ``"<triples>:<hash sum>"`` for *batch* — a graph the store holds nothing for
    is absent: ``"0:0"`` —, "") or (None, why the store did not answer)."""
    answer = store.select(fingerprint_sparql(batch), timeout=QUERY_TIMEOUT_SECONDS)
    if not answer.known:
        logger.warning("blackbox: verified asset fingerprints not read for %d asset(s) (%s)", len(batch), answer.reason)
        return None, answer.reason
    wanted = set(batch)
    return {graph: f"{_int(row.get('n'))}:{_int(row.get('s'))}" for row in answer.rows or []
            if (graph := extract_binding(row.get("g"))) in wanted}, ""


def _int(cell: object) -> int:
    try:
        return int(float(extract_binding(cell) or 0))
    except ValueError:
        return 0
