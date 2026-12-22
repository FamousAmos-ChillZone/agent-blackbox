"""Standalone Blackbox dashboard — a tiny FastAPI app bound to loopback.

Routes:

* ``GET /``                 → the single-page ``static/index.html``.
* ``GET /fonts/{name}``     → allowlisted, self-hosted brand fonts.
* ``GET /api/findings``     → findings.jsonl, newest-first, paged.
* ``GET /api/graph-status`` → curated threat counts + last sync + ruleset counts.
* ``GET /api/reports``      → recent outbound sightings from the community graph.
* ``GET /api/agents``       → distinct threat reporters + this node's own agent.
* ``GET /api/graph``        → threat entities from the VM, SWM, or WM view.

FastAPI/uvicorn come from the hermes ``[web]`` extra, imported lazily. Loopback only.
"""

from __future__ import annotations

import logging
from typing import Any

from ..kernel import constants, sparql_text, threat_ids
from .. import engine, sync
from . import (v1_routes, activity_routes, agents_routes, background, graph_status, page_routes, settings_routes, agent_coverage_routes, agent_hooks_routes, approval_routes, community_routes, direct_reads, docs_routes, frame_guard, graph_pages, guard_routes, lifecycle, model_connect_routes,
               notify_routes, playground_routes, protection_routes, security_routes, session_gate, shields_routes, sync_meter, verified_listing_routes)
from .assistant import runner as assistant_runner
from .graph_pages import _balanced_graph_entries, _graph_entries
from ..kernel.node_probe import NodeReadCache, RepeatGate
from .threat_detail_fields import DETAIL_FIELDS
from .safe_payloads import graph_tier_item

logger = logging.getLogger(__name__)

_SLOW_NODE_READ_SEC = 10.0   # a cached node read slower than this is logged (KI-335)
# A complete VM refresh pages through every curated rule. On a large graph it
# can take several minutes and saturate Blazegraph, so never repeat it on the
# dashboard's short status-poll interval. Manual sync remains available.
_RULESET_HEAVY_REFRESH_MIN_SEC = 15 * 60.0

#: The sub-packages that add their own routes and pages, each through ``register(app, swr)``.
_ROUTE_PACKAGES = (v1_routes, shields_routes, docs_routes, playground_routes, model_connect_routes, agent_coverage_routes, guard_routes, agent_hooks_routes, approval_routes, notify_routes, protection_routes, security_routes, verified_listing_routes)


def create_app(*, manage_blackbox: bool = False):
    """Build and return the FastAPI application."""
    from fastapi import FastAPI, Query

    from .. import audit, community, ruleset
    from ..kernel.dkg_client import extract_binding

    app = FastAPI(title="Agent Blackbox", docs_url=None, redoc_url=None)
    _wiring = app.state.wiring = engine.Wiring()   # the run's one settings reader, node clients and node probe (I2)

    # Browser-boundary hardening (KI-028 / LES-006): Host + Origin allowlist and a per-process change
    # token on every state-changing request, given only to a browser the person paired (session_gate).
    session_gate.install(app)   # loopback Hosts only
    frame_guard.install(app)   # outermost: no other page frames the dashboard, refusals included (clickjacking)

    work = background.install(app, manage_blackbox)   # the rescanner, the graph sync, the backend (I3)

    _PREFIX = sparql_text.GUARDIAN_PREFIX + " "

    # ---- non-blocking node reads -------------------------------------------
    # Node-backed reads are served stale-while-revalidate: the handler returns
    # the last good value instantly while a background thread recomputes it, and
    # every node call is gated on a cached liveness probe. A slow or dead node
    # never makes a poll wait. TTLs are generous: the poll serves from cache, so
    # the node is queried at most once per TTL per key, and graph data changes
    # slowly enough that ~20s of staleness is invisible.
    _SWR_TTL = 20.0         # refresh a cached node read at most this often
    # Node liveness: cached, debounced, and its outages logged (KI-335). The
    # 5 s check timeout stays generous — /api/status can take a couple of
    # seconds under load, and the debounce absorbs one check that still misses.
    _liveness = _wiring.liveness
    _node_reachable = _wiring.node_reachable
    _node_read_log = RepeatGate()
    _node_reads = NodeReadCache(default_ttl=_SWR_TTL, slow_seconds=_SLOW_NODE_READ_SEC, log_gate=_node_read_log)
    _swr, _swr_store = _node_reads.get, _node_reads.store

    def _community_read(cfg: Any) -> Any:
        """THE community read behind every dashboard statistic (R0d): the whole verified
        CommunityRead (reports counted by signer; disputes, curator view, budget — R2), or
        None before the first lands; stale-while-revalidate, so it never blocks a request."""
        def _load() -> Any:
            if not getattr(cfg, "context_graph_id", "") or not _node_reachable(cfg):
                return None   # keep the cached value; retry next poll
            try:
                read = community.read_verified_reports(_wiring.graph_client(cfg), cfg)
                return read if read.available else None  # unavailable: keep cached
            except Exception as exc:  # pragma: no cover - fail open
                logger.debug("blackbox dashboard: community read failed: %s", exc)
                return None
        return _swr("community:verified", _load, None)

    def _verified_reports(cfg: Any) -> list[Any]:
        read = _community_read(cfg)
        return list(read.reports) if read is not None else []

    page_routes.register(app)   # the page shell, its brand assets, fonts and vendored bundle (I3)

    settings_routes.register(app, _swr_store)   # GET/POST /api/settings (I3)

    assistant_runner.register(app)   # POST /api/blackbox-chat (I3)

    activity_routes.register(app)   # the findings, the activity trail and the sessions (I3)

    graph_status.register(app, _swr, _node_reachable)   # GET /api/graph-status (I3)

    agent_sources = agents_routes.AgentSources(_wiring, _swr, _node_reachable, _verified_reports, work.runtime)
    agents_routes.register(app, agent_sources, work.rescan)   # the Agents screen's routes (I3)

    @app.post("/api/sync")
    def sync_graphs() -> Any:
        """Start the canonical verified network sync without blocking HTTP (``sync.start_background``)."""
        return sync.start_background(_wiring.config, ruleset)

    def _tier_view(tier: str, default: str = "public") -> tuple:
        """Map a UI tier name to a DKG SPARQL view.

        ``public`` → verifiable-memory (the curated source of truth),
        ``community`` → shared-working-memory (the community's reports; flag-only),
        ``local`` → working-memory (this node's own private graph).
        """
        tier = (tier or default).lower()
        views = {
            "public": constants.VIEW_VERIFIABLE_MEMORY,
            "community": constants.VIEW_SHARED_WORKING_MEMORY,
            "local": constants.VIEW_WORKING_MEMORY,
        }
        if tier not in views:
            tier = default
        return tier, views[tier]

    @app.get("/api/graph")
    def graph(
        tier: str = Query("public"),
        limit: int = Query(5000, ge=1, le=50000),
        offset: int = Query(0, ge=0),
        q: str = Query("", max_length=200),
        category: str = Query("", max_length=40),
        ecosystem: str = Query("", max_length=80),
    ) -> Any:
        """Threats from one graph tier: ``public`` | ``community`` | ``local``."""
        tier, _view = _tier_view(tier)
        cfg = _wiring.config()

        if direct_reads.handles(cfg, tier):
            return direct_reads.page(cfg, limit=limit, offset=offset, q=q, category=category, ecosystem=ecosystem)
        if tier in {"public", "community"}:
            rs = ruleset.peek(cfg)
            # One shaping function: category from the identifier, community
            # strings sanitized, R3 stage fields carried (KI-197 / KI-198).
            all_threats = [graph_tier_item(item, community=tier == "community") for item in _graph_entries(rs, tier)]
            needle = str(q or "").strip().casefold()
            wanted_category = str(category or "").strip().casefold()
            wanted_ecosystem = str(ecosystem or "").strip().casefold()
            if wanted_category:
                all_threats = [
                    item for item in all_threats
                    if str(item.get("category") or "other").casefold() == wanted_category
                ]
            if wanted_ecosystem:
                all_threats = [
                    item for item in all_threats
                    if (str(item.get("identifier") or "").split(":")[1:2] or [""])[0].casefold()
                    == wanted_ecosystem
                ]
            if needle:
                all_threats = [
                    item for item in all_threats
                    if needle in " ".join(
                        str(item.get(key) or "")
                        for key in ("identifier", "name", "category", "severity")
                    ).casefold()
                ]
            elif not wanted_category and not wanted_ecosystem:
                all_threats = _balanced_graph_entries(all_threats)
            return graph_pages.page_response(rs, tier, all_threats, needle=needle, category=wanted_category, ecosystem=wanted_ecosystem, offset=offset, limit=limit)

        # The local tier reads the live working-memory view and is served
        # stale-while-revalidate.
        def _load() -> Any:
            if not _node_reachable(cfg):
                return None   # keep the default (empty) cached briefly; retry next poll
            seen: dict[str, dict[str, Any]] = {}
            try:
                client = _wiring.graph_client(cfg)
                agent_address = str(client.agent_identity().get("agentAddress") or "")
                # This machine's private audit records live in its OWN graph (audit.local_graph).
                local_graph = audit.local_audit_graph(client) or cfg.context_graph_id
                rows = ruleset.fetch_local_records(client, local_graph, agent_address) or []
                local_rules = ruleset.build_from_rows(rows, source="local")
                for rule in local_rules.graph_entries("local"):
                    identifier = str(rule.get("identifier") or "")
                    if identifier and identifier not in seen:
                        seen[identifier] = {
                            "identifier": identifier,
                            "category": rule.get("category") or "other",
                            "severity": str(rule.get("severity") or "info").lower(),
                            "name": rule.get("name") or "",
                        }
            except Exception as exc:  # pragma: no cover - fail open
                logger.debug("blackbox dashboard: graph query failed: %s", exc)
            return {"tier": tier, "threats": list(seen.values())}

        return _swr("graph:" + tier, _load, {"tier": tier, "threats": []})

    community_endpoints = community_routes.register_community_routes(app, community_read=_community_read, node_reachable=_node_reachable)
    sync_meter.register_sync_meter_routes(app, load_config=_wiring.config, node_reachable=_node_reachable, verified_rules=lambda cfg: sync.graph_source_count(ruleset.peek(cfg), "public"))
    for routes in _ROUTE_PACKAGES:   # /api/shields* and each shield page; /docs and /api/docs
        routes.register(app, _swr)
    @app.get("/api/threat")
    def threat(identifier: str = Query(..., min_length=1), tier: str = Query("public")) -> Any:
        """Targeted threat detail in the requested tier; unavailable reads are explicit."""
        tier, view = _tier_view(tier, default="public")
        cfg = _wiring.config()
        if direct_reads.handles(cfg, tier):
            return direct_reads.lookup(cfg, identifier, tier)
        if tier == "community":
            return graph_pages.community_threat(ruleset.peek(cfg), identifier)
        category = threat_ids.category_for(identifier)
        detail: dict[str, Any] = {
            "identifier": identifier,
            "tier": tier,
            "category": category,
            "sources": [],
            "references": [],
            "found": False,
        }
        cached_rule = graph_pages.rule_for(ruleset.peek(cfg), tier, identifier)
        if cached_rule:
            detail.update({
                key: value
                for key, value in cached_rule.items()
                if key not in {"pattern", "source"} and value is not None and value != ""
            })
            detail["found"] = True
        # A threat and its ThreatReports share g:identifier; one point-lookup
        # returns both and we separate them in Python. Far cheaper than a SPARQL
        # FILTER NOT EXISTS (~3x slower, re-scans the view per row) and folds the
        # reporter count into the same round-trip.
        lit = sparql_text.sparql_string_literal(identifier)   # the kernel's one escaper: quotes, backslashes, newlines
        rdf_type = constants.RDF_TYPE
        try:
            # Skip the point-lookup on an unreachable node so opening a threat
            # can't hang on a dead node.
            client = _wiring.graph_client(cfg) if _node_reachable(cfg) else None
            if client is None:
                rows = []
            else:
                subject = sparql_text.sparql_iri(cached_rule.get("subject"))   # "" when it cannot be written as <iri>
                if subject:
                    lookup = f"SELECT ?t ?p ?o WHERE {{ VALUES ?t {{ {subject} }} ?t ?p ?o }}"
                else:
                    lookup = _PREFIX + f'SELECT ?t ?p ?o WHERE {{ ?t g:identifier {lit} . ?t ?p ?o }}'
                agent_address = None
                if tier == "local":
                    identity = client.agent_identity()
                    agent_address = str(identity.get("agentAddress") or "")
                graph = (audit.local_audit_graph(client) or cfg.context_graph_id) if tier == "local" else cfg.context_graph_id
                rows = client.query(lookup, graph, view=view, agent_address=agent_address)
            subjects: dict[str, list[Any]] = {}
            for row in rows:
                subjects.setdefault(extract_binding(row.get("t")), []).append(
                    (extract_binding(row.get("p")), extract_binding(row.get("o")))
                )
            reporters = set()
            for pairs in subjects.values():
                types = {obj for (pred, obj) in pairs if pred == rdf_type}
                if constants.REPORT_TYPE_IRI in types:  # a sighting, not the threat
                    for pred, obj in pairs:
                        if pred == constants.REPORTER_PRED and obj:
                            reporters.add(obj)
                        elif pred == constants.FRAMEWORK_PRED and obj:
                            detail.setdefault("framework", obj)
                    continue
                if constants.FALSE_POSITIVE_TYPE_IRI in types:
                    continue
                detail["found"] = True  # the threat asset itself
                for pred, obj in pairs:
                    if pred in {constants.REFERENCE_PRED, "http://schema.org/citation"}:
                        if obj and obj not in detail["references"]:
                            detail["references"].append(obj)
                    elif pred in {constants.SOURCE_PRED, "urn:defender:p:source"}:
                        if obj and obj not in detail["sources"]:
                            detail["sources"].append(obj)
                    elif pred == "urn:defender:p:contributor":
                        detail["contributor"] = obj
                    elif pred in DETAIL_FIELDS:
                        detail[DETAIL_FIELDS[pred]] = obj
            detail["reporters"] = len(reporters)
        except Exception as exc:  # pragma: no cover - fail open
            logger.debug("blackbox dashboard: threat detail query failed: %s", exc)
        return detail

    # Prime the SWR node caches at boot so the first load shows data instead of a "Loading…"
    # window. Liveness first, so the reads see the node's true state; two passes: the first
    # spawns each refresh, the second lands it. Ends with the app (lifecycle.run_in_background).
    lifecycle.run_in_background(app, name="cache warm", passes=2, pause_s=2.5, calls=[
        lambda: _liveness.check_now(_wiring.config()),
        lambda: graph_status.status_payload(_wiring, _swr, _node_reachable),
        # Explicit arguments: outside a request the Query(...) defaults are objects (KI-498).
        lambda: graph(tier="public", limit=5000, offset=0, q="", category="", ecosystem=""),
        lambda: community_endpoints.reports(50),
        lambda: agents_routes.agents_payload(agent_sources),
    ])

    return app


def start_dashboard(port: int = constants.DEFAULT_DASHBOARD_PORT, prepare: Any = None) -> None:
    """Run the dashboard with uvicorn on ``127.0.0.1:{port}`` (blocking); *prepare* gets the server first."""
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(create_app(manage_blackbox=True), host="127.0.0.1", port=int(port), log_level="warning"))
    if prepare is not None:
        prepare(server)   # e.g. ``command.record_when_serving``: something to do once the port is bound
    server.run()
