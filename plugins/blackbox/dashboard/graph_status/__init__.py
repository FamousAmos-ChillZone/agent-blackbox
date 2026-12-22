"""``GET /api/graph-status``: the counts and the configuration the dashboard's status card draws, and how the
verified graph's sync is going (its state, what it is doing now, Blackbox's readiness). The node's own sync probe
is read through the dashboard's stale-while-revalidate cache, so a slow node never makes the poll wait. Moved out
of ``server.create_app`` as is (engine SDK I3: ``create_app`` only composes).

Usage::

    graph_status.register(app, swr, node_reachable)
"""

from __future__ import annotations

import time
from typing import Any, Callable

from ... import audit, sync
from ...kernel.config import mode_answer
from ...kernel.node_probe import node_sync_probe
from ...sync import state as sync_state
from .. import direct_reads, sync_meter
from ..sync_labels import _community_progress, _is_hidden_swm_catchup_error, not_subscribed_activity, verified_sync_label
from .activity import _sync_activity
from .health import _blackbox_sync_health, _dkg_durable_progress, _graph_sync_state


def status_payload(wiring: Any, _swr: Callable[..., Any], _node_reachable: Callable[[Any], bool]) -> Any:
    """``GET /api/graph-status``'s answer (*wiring*: the app's; *_swr*: the node-read cache; *_node_reachable*: its probe)."""
    from fastapi.responses import JSONResponse   # late, as every route package: the web extra may be missing
    cfg = wiring.config()
    result = direct_reads.status(cfg)
    if isinstance(result, JSONResponse):
        return result
    rs, counts = result
    public = sync.graph_source_count(rs, "public")
    community = len(getattr(rs, "community", {}) or {})

    # Catch-up state must stay independent from the potentially expensive
    # SWM sightings COUNT. Otherwise a busy store can hide the live
    # queued/running state (and therefore the dashboard loader) for minutes.
    g = _swr("graph-sync-status", lambda: node_sync_probe(cfg, reachable=_node_reachable(cfg)),
             {"node_reachable": False, "catchup": {}, "subscribed": True}, ttl=4.0)
    sightings = 0
    total_rules = sum(int(v or 0) for v in counts.values())
    catchup = g.get("catchup") if isinstance(g.get("catchup"), dict) else {}
    node_catchup_state = str(catchup.get("status") or "")
    catchup_result = catchup.get("result") if isinstance(catchup.get("result"), dict) else {}
    catchup_error = catchup.get("error") or catchup_result.get("error") or ""
    public_catchup_state = (
        "" if _is_hidden_swm_catchup_error(catchup_error) else node_catchup_state
    )
    catchup_state = node_catchup_state
    authoritative_sync = sync_state.read_for_graph(cfg.context_graph_id)
    authoritative_running = authoritative_sync.get("status") == "running"
    authoritative_done = authoritative_sync.get("status") == "done"
    if authoritative_running:
        authoritative_sync = {
            **authoritative_sync,
            **_dkg_durable_progress(cfg.dkg_home, cfg.context_graph_id),
        }
    # This count is measured from locally committed rows and can advance
    # ahead of the materialized ruleset cache during a large snapshot.
    if authoritative_running:
        try:
            public = max(public, int(authoritative_sync.get("public_entries") or 0))
        except (TypeError, ValueError):
            pass
    if authoritative_running:
        # The curator-pinned durable transfer is intentionally separate
        # from DKG's generic catch-up job. Keep the loader honest while a
        # partial but usable VM snapshot is being expanded in the
        # background.
        catchup_state = "running"
    elif authoritative_done and node_catchup_state.lower() not in {"queued", "running"}:
        # The curator transfer records both tiers, including a legitimate
        # zero-entry SWM.  Prefer that completed result over a stale generic
        # catch-up probe/connection hint.
        catchup_state = "done"
    public_state = (
        "syncing"
        if authoritative_running
        else _graph_sync_state(
            public,
            g["node_reachable"],
            public_catchup_state, still_arriving=sync_meter.verified_graph_still_arriving(cfg),
            settled=(
                authoritative_done
                and public
                >= int(authoritative_sync.get("expected_public_entries") or public or 0)
            ),
        )
    )
    connection: dict[str, Any] = {}   # no join step in Blackbox: a public graph has no approval to wait for
    unsubscribed = bool(g["node_reachable"]) and g.get("subscribed") is False and not authoritative_running
    if unsubscribed:   # KI-215: never count minutes on a graph this node does not follow
        public_state = "not-subscribed"
    activity = not_subscribed_activity() if unsubscribed else _sync_activity(
        public=public,
        community=community,
        node_reachable=bool(g["node_reachable"]),
        catchup=catchup,
        connection=connection,
        transfer=authoritative_sync,
    )
    blackbox_health = _blackbox_sync_health(
        public=public,
        sync_interval=cfg.sync_interval,
        activity=activity,
        transfer=authoritative_sync,
        node_reachable=bool(g["node_reachable"]),
    )
    if activity["status"] in {"running", "waiting"}:
        if public_state == "empty":
            public_state = "syncing"

    return {
        "mode": mode_answer(cfg),
        "context_graph_id": cfg.context_graph_id,
        "dkg_url": cfg.dkg_url,
        "dkg_home": cfg.dkg_home,
        "dkg_bin": cfg.dkg_bin,
        "node_reachable": g["node_reachable"],
        "sync_interval": cfg.sync_interval,
        **direct_reads.metadata(cfg, rs),
        # moves on a pulse (not a VM sync): the page reloads the Community tab on it (FIX-0038)
        "community_version": getattr(rs, "community_fingerprint", "") or None,
        "ruleset": counts,
        "curated": public,
        "community": community,
        "sightings": sightings,
        "findings_logged": audit.count_findings(),
        "connection": connection,
        "sync_progress": {
            "public": {
                "count": int(public or 0),
                "state": public_state,
                "label": verified_sync_label(public_state),
            },
            "community": _community_progress(cfg, rs, community),
            "catchup": {
                "status": catchup_state or "idle",
                "started_at": (
                    authoritative_sync.get("started_at")
                    if authoritative_sync.get("status") == "running"
                    else catchup.get("startedAt")
                ),
                "finished_at": catchup.get("finishedAt"),
            },
            "authoritative": authoritative_sync,
            "activity": activity,
            "blackbox": blackbox_health,
            "ruleset_total": total_rules,
            "age_seconds": max(0, int(time.time() - float(rs.synced_at or 0))) if rs.synced_at else None,
        },
    }


def register(app: Any, swr: Callable[..., Any], node_reachable: Callable[[Any], bool]) -> None:
    """Add ``GET /api/graph-status`` to *app*; *swr* is the dashboard's node-read cache, *node_reachable* its probe."""
    from ... import engine

    wiring = engine.Wiring.of(app)

    @app.get("/api/graph-status")
    def graph_status() -> Any:
        return status_payload(wiring, swr, node_reachable)


__all__ = ["register", "status_payload"]
