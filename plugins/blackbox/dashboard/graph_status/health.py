"""How the verified graph's sync is going, as the Graph status card says it: the verified tier's state
(:func:`_graph_sync_state`), the durable transfer's own progress (:func:`_dkg_durable_progress`) and Blackbox's
readiness verdict over both (:func:`_blackbox_sync_health`: ready, catching up, overdue or stalled). Pure functions
of what the route read. Moved out of ``dashboard/server.py`` as is (engine SDK I3).
"""

from __future__ import annotations

import time
from typing import Any

from ...sync import read_durable_progress

_BLACKBOX_READY_PERCENT = 80.0
_BLACKBOX_MIN_OVERDUE_SEC = 10 * 60.0
_BLACKBOX_STALLED_SYNC_SEC = 10 * 60.0


def _dkg_durable_progress(dkg_home: str, context_graph_id: str) -> dict[str, Any]:
    """Read the latest resumable VM offset reported by the managed DKG."""
    return read_durable_progress(dkg_home, context_graph_id)


def _graph_sync_state(
    count: int,
    node_reachable: bool,
    catchup_status: str,
    *,
    settled: bool = False, still_arriving: bool = False,
) -> str:
    """Map queryable rows + DKG recovery state to an honest UI state; rules over a graph still arriving are "syncing", never "ready"."""
    if settled:
        # An authoritative snapshot can legitimately settle a tier at zero.
        return "ready"
    if node_reachable and (still_arriving or str(catchup_status or "").lower() in {"queued", "running"}):
        return "syncing"
    if str(catchup_status or "").lower() in {
        "failed",
        "cancelled",
        "denied",
        "unreachable",
        "deferred",
    }:
        return "incomplete"
    if int(count or 0) > 0:
        return "ready"
    if not node_reachable:
        return "unreachable"
    return "empty"


def _blackbox_sync_health(
    *,
    public: int,
    sync_interval: Any,
    activity: dict[str, Any],
    transfer: dict[str, Any],
    node_reachable: bool = True,
    now: Any = None,
) -> dict[str, Any]:
    """Describe whether Agent Blackbox needs a graph update.

    The DKG has no lightweight remote threat-count endpoint, so an idle node
    cannot honestly claim an exact percentage of the curator graph. During a
    transfer we can use the verified snapshot manifest progress; while idle we
    use the authoritative cross-process result and its age.
    """
    current_time = float(time.time() if now is None else now)
    interval = max(1.0, float(sync_interval or 1.0))
    overdue_after = max(_BLACKBOX_MIN_OVERDUE_SEC, interval * 2.0)
    activity_status = str(activity.get("status") or "idle").lower()
    transfer_status = str(transfer.get("status") or "").lower()
    raw_percent = activity.get("percent")
    try:
        percent = float(raw_percent) if raw_percent is not None else None
    except (TypeError, ValueError):
        percent = None

    base: dict[str, Any] = {
        "out_of_sync": False,
        "state": "ready",
        "reason": "fresh",
        "protection_available": int(public or 0) > 0,
        "coverage_percent": percent,
        "ready_percent": _BLACKBOX_READY_PERCENT,
        "overdue_after_seconds": int(overdue_after),
        "stalled_after_seconds": int(_BLACKBOX_STALLED_SYNC_SEC),
        "last_success_at": (
            transfer.get("updated_at") if transfer_status == "done" else None
        ),
    }

    if not node_reachable:
        return {
            **base,
            "out_of_sync": int(public or 0) <= 0,
            "state": "node-offline",
            "reason": "local-node-offline",
        }

    if activity_status in {"running", "waiting"}:
        updated_at = activity.get("updated_at") or transfer.get("updated_at")
        try:
            stalled = (
                updated_at is not None
                and current_time - float(updated_at) > _BLACKBOX_STALLED_SYNC_SEC
            )
        except (TypeError, ValueError):
            stalled = False
        if stalled:
            below_threshold = percent is not None and percent < _BLACKBOX_READY_PERCENT
            return {
                **base,
                "out_of_sync": bool(below_threshold or int(public or 0) <= 0),
                "state": "sync-stalled",
                "reason": "sync-stalled",
            }
        below_threshold = percent is not None and percent < _BLACKBOX_READY_PERCENT
        no_protection_yet = int(public or 0) <= 0
        return {
            **base,
            "out_of_sync": bool(below_threshold or no_protection_yet),
            "state": "updating",
            "reason": "sync-progress",
        }

    if int(public or 0) <= 0:
        return {
            **base,
            "out_of_sync": True,
            "state": "needs-update",
            "reason": "no-local-threats",
        }

    if transfer_status == "failed" or activity_status == "failed":
        return {
            **base,
            # Keep the failure in status metadata, but do not show a prominent
            # warning while the last verified graph still protects the agent.
            "out_of_sync": False,
            "state": "update-failed",
            "reason": "last-sync-failed",
        }

    last_success = base["last_success_at"]
    if last_success is not None:
        try:
            age = max(0.0, current_time - float(last_success))
        except (TypeError, ValueError):
            age = 0.0
        if age > overdue_after:
            return {
                **base,
                # Staleness remains observable without alarming users while a
                # usable verified graph is still loaded.
                "out_of_sync": False,
                "state": "overdue",
                "reason": "last-success-overdue",
            }

    return base
