"""What Blackbox recorded on this machine: ``GET /api/findings`` (the threats it flagged, newest first),
``/api/audit`` (the full agent-activity trail) and ``/api/local-activity`` (sessions → tool calls → threats,
rebuilt from this machine's own logs, never the node). Each answer carries the current mode. Moved out of
``server.create_app`` as is (engine SDK I3: ``create_app`` only composes).

Usage::

    activity_routes.register(app)
"""

from __future__ import annotations

from typing import Any


def register(app: Any) -> None:
    """Add the three activity reads to *app* (a FastAPI app); the mode comes from the app's wiring."""
    from fastapi import Query

    from ... import audit, engine
    from ...kernel.config import mode_answer

    wiring = engine.Wiring.of(app)

    @app.get("/api/findings")
    def findings(limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> Any:
        items = audit.read_findings(limit=limit, offset=offset)
        return {
            "mode": mode_answer(wiring.config()),
            "findings": items,
            "total": audit.count_findings(),
        }

    @app.get("/api/audit")
    def audit_events(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)) -> Any:
        """Full agent-activity trail: session lifecycle + API + tool-call events."""
        items = audit.read_audit(limit=limit, offset=offset)
        return {
            "mode": mode_answer(wiring.config()),
            "entries": items,
            "total": audit.count_audit(),
        }

    @app.get("/api/local-activity")
    def local_activity(sessions: int = Query(60, ge=1, le=200)) -> Any:
        """Local threat activity as sessions -> tool calls -> threats.

        Reconstructed from this machine's event logs, never the DKG node.
        """
        data = audit.read_local_activity(max_sessions=sessions)
        return {"mode": mode_answer(wiring.config()), **data}
