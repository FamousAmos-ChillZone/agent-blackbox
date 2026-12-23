"""The threat graph's reads and its sync button: ``GET /api/graph`` (one tier's threats, paged and filtered,
:func:`graph_payload`), ``GET /api/threat`` (one threat's detail in a tier, :func:`threat_payload`) and
``POST /api/sync`` (start the canonical verified sync without blocking). Moved out of ``server.create_app`` as is
(engine SDK I3: ``create_app`` only composes).

Usage::

    graph_routes.register(app, GraphSources(wiring, swr, node_reachable, community_read))
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Callable

from ... import audit, ruleset, sync
from ...kernel import constants
from .. import direct_reads, graph_pages
from ..graph_pages import _balanced_graph_entries, _graph_entries
from ..safe_payloads import graph_tier_item

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class GraphSources:
    """What the graph reads take: the app's *wiring* (its settings and node client), the dashboard's node-read cache
    *swr* and node probe *node_reachable*, and the server's cached community read *community_read*."""

    wiring: Any
    swr: Callable[..., Any]
    node_reachable: Callable[[Any], bool]
    community_read: Callable[[Any], Any]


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


def graph_payload(src: GraphSources, tier: str, limit: int, offset: int, q: str, category: str, ecosystem: str) -> Any:
    """Threats from one graph tier: ``public`` | ``community`` | ``local``."""
    tier, _view = _tier_view(tier)
    cfg = src.wiring.config()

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
        if not src.node_reachable(cfg):
            return None   # keep the default (empty) cached briefly; retry next poll
        seen: dict[str, dict[str, Any]] = {}
        try:
            client = src.wiring.graph_client(cfg)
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
        except Exception as exc:  # health: allow BLE001 -- fail-open read moved as is from server.create_app (I3)
            logger.debug("blackbox dashboard: graph query failed: %s", exc)
        return {"tier": tier, "threats": list(seen.values())}

    return src.swr("graph:" + tier, _load, {"tier": tier, "threats": []})


def threat_payload(src: GraphSources, identifier: str, tier: str) -> Any:
    """Targeted threat detail in the requested tier; unavailable reads are explicit."""
    tier, view = _tier_view(tier, default="public")
    cfg = src.wiring.config()
    if direct_reads.handles(cfg, tier):
        return direct_reads.lookup(cfg, identifier, tier)
    if tier == "community":
        return graph_pages.community_threat(ruleset.peek(cfg), identifier)

    # The local tier reads this node's own audit graph as this node's agent; the shared tiers the verified graph.
    def where(client: Any) -> tuple:
        if tier != "local":
            return cfg.context_graph_id, None
        agent_address = str(client.agent_identity().get("agentAddress") or "")
        return audit.local_audit_graph(client) or cfg.context_graph_id, agent_address

    # Skip the point-lookup on an unreachable node so opening a threat can't hang on a dead node.
    return ruleset.rule_detail(ruleset.peek(cfg), lambda: src.wiring.graph_client(cfg) if src.node_reachable(cfg) else None,
                               identifier, tier, view=view, where=where)


def register(app: Any, src: GraphSources) -> None:
    """Add the graph reads and the sync button to *app* (a FastAPI app)."""
    from fastapi import Query

    @app.post("/api/sync")
    def sync_graphs() -> Any:
        """Start the canonical verified network sync without blocking HTTP (``sync.start_background``)."""
        return sync.start_background(src.wiring.config, ruleset)

    @app.get("/api/graph")
    def graph(
        tier: str = Query("public"),
        limit: int = Query(5000, ge=1, le=50000),
        offset: int = Query(0, ge=0),
        q: str = Query("", max_length=200),
        category: str = Query("", max_length=40),
        ecosystem: str = Query("", max_length=80),
    ) -> Any:
        return graph_payload(src, tier, limit, offset, q, category, ecosystem)

    @app.get("/api/threat")
    def threat(identifier: str = Query(..., min_length=1), tier: str = Query("public")) -> Any:
        return threat_payload(src, identifier, tier)


__all__ = ["GraphSources", "graph_payload", "register", "threat_payload"]
