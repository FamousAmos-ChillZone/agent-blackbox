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
from ...kernel import constants, sparql_text, threat_ids
from ...kernel.dkg_client import extract_binding
from .. import direct_reads, graph_pages
from ..graph_pages import _balanced_graph_entries, _graph_entries
from ..safe_payloads import graph_tier_item
from ..threat_detail_fields import DETAIL_FIELDS

logger = logging.getLogger(__name__)

_PREFIX = sparql_text.GUARDIAN_PREFIX + " "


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


def threat_payload(src: GraphSources, identifier: str, tier: str) -> Any:  # health: allow CC -- moved as is from server.create_app (I3); splitting it is its own change
    """Targeted threat detail in the requested tier; unavailable reads are explicit."""
    tier, view = _tier_view(tier, default="public")
    cfg = src.wiring.config()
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
        client = src.wiring.graph_client(cfg) if src.node_reachable(cfg) else None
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
    except Exception as exc:  # health: allow BLE001 -- fail-open read moved as is from server.create_app (I3)
        logger.debug("blackbox dashboard: threat detail query failed: %s", exc)
    return detail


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
