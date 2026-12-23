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

from ..kernel import constants
from .. import engine, sync
from . import (v1_routes, activity_routes, agents_routes, background, graph_routes, graph_status, page_routes, settings_routes, agent_coverage_routes, agent_hooks_routes, approval_routes, community_routes, docs_routes, frame_guard, guard_routes, lifecycle, model_connect_routes,
               notify_routes, playground_routes, protection_routes, security_routes, session_gate, shields_routes, sync_meter, verified_listing_routes)
from .assistant import runner as assistant_runner
from ..kernel.node_probe import NodeReadCache, RepeatGate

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
    from fastapi import FastAPI

    from .. import community, ruleset

    app = FastAPI(title="Agent Blackbox", docs_url=None, redoc_url=None)
    # The run's one settings reader, node clients and node probe (I2), and the agents map's reader (the Docs registry).
    _wiring = app.state.wiring = engine.Wiring(agents_map=docs_routes.read_agents_map)

    # Browser-boundary hardening (KI-028 / LES-006): Host + Origin allowlist and a per-process change
    # token on every state-changing request, given only to a browser the person paired (session_gate).
    session_gate.install(app)   # loopback Hosts only
    frame_guard.install(app)   # outermost: no other page frames the dashboard, refusals included (clickjacking)

    work = background.install(app, manage_blackbox)   # the rescanner, the graph sync, the backend (I3)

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

    graph_sources = graph_routes.GraphSources(_wiring, _swr, _node_reachable, _community_read)
    graph_routes.register(app, graph_sources)   # /api/sync, /api/graph, /api/threat (I3)

    community_endpoints = community_routes.register_community_routes(app, community_read=_community_read, node_reachable=_node_reachable)
    sync_meter.register_sync_meter_routes(app, load_config=_wiring.config, node_reachable=_node_reachable, verified_rules=lambda cfg: sync.graph_source_count(ruleset.peek(cfg), "public"))
    for routes in _ROUTE_PACKAGES:   # /api/shields* and each shield page; /docs and /api/docs
        routes.register(app, _swr)

    # Prime the SWR node caches at boot so the first load shows data instead of a "Loading…"
    # window. Liveness first, so the reads see the node's true state; two passes: the first
    # spawns each refresh, the second lands it. Ends with the app (lifecycle.run_in_background).
    lifecycle.run_in_background(app, name="cache warm", passes=2, pause_s=2.5, calls=[
        lambda: _liveness.check_now(_wiring.config()),
        lambda: graph_status.status_payload(_wiring, _swr, _node_reachable),
        # Explicit arguments: outside a request the Query(...) defaults are objects (KI-498).
        lambda: graph_routes.graph_payload(graph_sources, "public", 5000, 0, "", "", ""),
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
