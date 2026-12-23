"""The dashboard's verified-sync meter route: ``GET /api/verified-sync``, one cached reading per
:data:`CACHE_SECONDS`, fed to :data:`WATCH` and carrying the sync's phase.

The meter itself (what it reads and how it combines the three numbers) is ``sync.meter``; this module
registers its route and answers the dashboard process's own questions about it (:func:`current_state`,
:func:`first_sync_state`). Registered by :func:`.server.create_app` through
:func:`register_sync_meter_routes` → ``GET /api/verified-sync``.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import asdict, replace
from typing import Any, Callable, Optional

from ...sync import meter   # the meter itself (moved from here: DEC-PENDING-3d1ae9)
from . import lookup_alarm   # the finding when the threat graph cannot answer (L8)

logger = logging.getLogger(__name__)

#: The meter's names, as this module served them before the move: its routes read them from here, so a
#: caller (or a test) that replaces one here changes what the route does.
STALL_SECONDS = meter.STALL_SECONDS
WATCH = meter.WATCH
CountReading = meter.CountReading
DownloadCountReader = meter.DownloadCountReader
GraphSizeAnchor = meter.GraphSizeAnchor
SyncMeter = meter.SyncMeter
SyncProgress = meter.SyncProgress
SyncProgressWatch = meter.SyncProgressWatch
build_sync_meter = meter.build_sync_meter
lookup_status = meter.lookup_status
read_sync_meter = meter.read_sync_meter
sync_phase = meter.sync_phase
verified_graph_still_arriving = meter.verified_graph_still_arriving

#: Seconds one meter reading is reused — the page polls every few seconds. A reading is
#: local reads only (the node's log tail, the compile record, the background count).
CACHE_SECONDS = 10.0


def register_sync_meter_routes(app: Any, *, load_config: Callable[[], Any],
                               node_reachable: Callable[[Any], bool],
                               verified_rules: Callable[[Any], int],
                               count_reader: Optional[DownloadCountReader] = None) -> Callable[[], dict[str, Any]]:
    """Add ``GET /api/verified-sync`` to *app* (a FastAPI app); returns the handler.

    Each reading also feeds :data:`WATCH` and carries the sync's phase (:func:`sync_phase`).
    *node_reachable* is the server's cached liveness probe (never blocks);
    *verified_rules* maps cfg → the compiled verified-rule count; *count_reader*
    (default: a new background :class:`.download_counts.DownloadCountReader`) holds
    the node's downloaded count. Readings are
    cached for :data:`CACHE_SECONDS` behind one lock, so concurrent polls
    trigger one node query, not one each.
    """
    lock = threading.Lock()
    cached: dict[str, Any] = {"at": -1e9, "body": None}
    anchor = GraphSizeAnchor()
    counts = count_reader or DownloadCountReader()

    @app.get("/api/verified-sync")
    def verified_sync() -> dict[str, Any]:
        with lock:
            if cached["body"] is None or time.monotonic() - cached["at"] >= CACHE_SECONDS:
                cfg = load_config()
                meter = read_sync_meter(cfg, node_reachable=node_reachable(cfg), verified_rules=verified_rules(cfg),
                                        anchor=anchor, counts=counts)
                progress = WATCH.observe(meter)
                phase, phase_text = sync_phase(meter, progress.stalled)
                meter = replace(meter, phase=phase, phase_text=phase_text, running_since=progress.running_since,
                                last_progress=progress.last_progress)
                cached["body"], cached["at"] = asdict(meter), time.monotonic()
            return dict(cached["body"])

    _READER.handler = verified_sync
    return verified_sync


class _ReaderHolder:
    """The dashboard's one registered ``/api/verified-sync`` handler (one dashboard per process)."""

    handler: Optional[Callable[[], dict[str, Any]]] = None


_READER = _ReaderHolder()


def current_state() -> str:
    """The meter's ``state`` now (``synced`` / ``syncing`` / ``unknown`` / ``counting`` / ``unavailable``), from the
    cached reading (at most one node query per :data:`CACHE_SECONDS`); ``unavailable`` before the
    dashboard registered the meter or when it cannot be read. Shield pages ask this."""
    if _READER.handler is None:
        return "unavailable"
    try:
        return str(_READER.handler().get("state") or "unavailable")
    except Exception as exc:   # health: allow BLE001 -- a page never breaks on the meter
        logger.debug("blackbox: sync meter unreadable for a shield page: %s", exc)
        return "unavailable"


def first_sync_state() -> str:
    """:meth:`SyncProgressWatch.first_sync` for the health checks, after one meter reading when this
    process has not read the meter yet — the first health poll of a fresh dashboard comes before the
    page's first meter poll, and an unread watch said "" (no sync running), so a first sync in progress
    showed "UNPROTECTED: run blackbox sync --wait" (KI-475). Reads the meter at most once per process."""
    if not WATCH.observed and _READER.handler is not None:
        try:
            _READER.handler()
        except Exception as exc:   # health: allow BLE001 -- a meter that cannot be read leaves the health check as it was
            logger.debug("blackbox: sync meter unreadable for the health check: %s", exc)
    return WATCH.first_sync()


__all__ = ["STALL_SECONDS", "WATCH", "CountReading", "DownloadCountReader", "GraphSizeAnchor", "SyncMeter", "SyncProgress", "SyncProgressWatch",
           "build_sync_meter", "current_state", "first_sync_state", "lookup_alarm", "lookup_status", "read_sync_meter", "register_sync_meter_routes", "sync_phase",
           "verified_graph_still_arriving"]
