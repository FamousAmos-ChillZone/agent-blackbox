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

Cost (LES-184/186): one query per :data:`BATCH` assets (:data:`FINGERPRINT_QUERY`), bound to their
graphs by VALUES, never a whole-store aggregate; a per-refresh :data:`BUDGET_SECONDS`, assets checked
longest ago first, so a slow store spreads the round over refreshes. Its cost on a real store copy,
with the read-front hop, is a release gate (timed by the DKG node specialist).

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

import logging
import time
from dataclasses import replace
from typing import Iterable, Mapping, Optional

from ...kernel import sparql_text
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
#: What the store gives for an asset graph that holds nothing (no row comes back for it).
EMPTY = "0:0"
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
    """*facts* with the in-scope assets' fingerprints read: recorded where none is yet, compared
    where one is (``changed`` set to what the store holds now, or cleared when it matches again).
    Assets checked longest ago go first; the first query the store cannot answer ends the round
    (the rest keep their last verdict — a changed asset stays changed)."""
    checked = dict(facts)
    if store is None:
        return checked
    now = time.time() if now is None else now
    due = sorted((graph for graph in graphs if graph in checked), key=lambda graph: (checked[graph].checked_at, graph))
    deadline = time.monotonic() + budget_seconds
    for start in range(0, len(due), BATCH):
        if time.monotonic() >= deadline:
            logger.info("blackbox: verified asset fingerprints — %d asset(s) wait for the next refresh", len(due) - start)
            break
        batch = due[start:start + BATCH]
        read = _read(store, batch)
        if read is None:
            break
        for graph in batch:
            checked[graph] = _judged(graph, checked[graph], read.get(graph, EMPTY), now)
        time.sleep(PAUSE_SECONDS)
    return checked


def changed_assets(facts: Mapping[str, AssetFacts], graphs: Iterable[str]) -> frozenset[str]:
    """The assets among *graphs* whose content no longer matches their fingerprint."""
    return frozenset(graph for graph in graphs if (fact := facts.get(graph)) is not None and fact.changed)


def changed_reason(changed: frozenset[str]) -> str:
    """The lookup's could-not-tell reason (and the health alarm's text) while *changed* is not empty."""
    return (f"{len(changed)} verified asset(s) changed in the local store since they were first read "
            f"(not believed until the node's copy matches again; `blackbox sync --rebuild-store` if it does not)")


def refetch_due(changed_now: frozenset[str], changed_before: frozenset[str], last_refetch_at: float,
                now: float) -> bool:
    """True when the refresh should ask the node for a catch-up: an asset changed that was not
    changed before, and the last such request is :data:`REFETCH_MIN_SECONDS` old."""
    return bool(changed_now - changed_before) and now - last_refetch_at >= REFETCH_MIN_SECONDS


def _judged(graph: str, fact: AssetFacts, fingerprint: str, now: float) -> AssetFacts:
    if not fact.fingerprint:
        # An asset that holds nothing yet (its data still arriving) is not fingerprinted: recording
        # "empty" would make its real content read as a change. Read again next refresh.
        return fact if fingerprint == EMPTY else replace(fact, fingerprint=fingerprint, checked_at=now, changed="")
    if fingerprint == fact.fingerprint:
        if fact.changed:
            logger.warning("blackbox: verified asset %s matches its fingerprint again; trusted again", graph)
        return replace(fact, checked_at=now, changed="")
    if fingerprint != fact.changed:
        logger.error("blackbox: SECURITY verified asset %s changed in the local store (recorded %s, now %s); "
                     "its rules are not believed", graph, fact.fingerprint, fingerprint)
    return replace(fact, checked_at=now, changed=fingerprint)


def _read(store: StoreClient, batch: list[str]) -> Optional[dict[str, str]]:
    """Asset graph → ``"<triples>:<hash sum>"`` for *batch* (a graph the store holds nothing for
    is absent: ``"0:0"``); None when the store did not answer."""
    answer = store.select(fingerprint_sparql(batch), timeout=QUERY_TIMEOUT_SECONDS)
    if not answer.known:
        logger.warning("blackbox: verified asset fingerprints not read (%s); retrying next refresh", answer.reason)
        return None
    wanted = set(batch)
    return {graph: f"{_int(row.get('n'))}:{_int(row.get('s'))}" for row in answer.rows or []
            if (graph := extract_binding(row.get("g"))) in wanted}


def _int(cell: object) -> int:
    try:
        return int(float(extract_binding(cell) or 0))
    except ValueError:
        return 0
