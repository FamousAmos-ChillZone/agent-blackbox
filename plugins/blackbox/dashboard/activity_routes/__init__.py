"""What Blackbox recorded on this machine: ``GET /api/findings`` (the threats it flagged, newest first),
``/api/audit`` (the full agent-activity trail) and ``/api/local-activity`` (sessions → tool calls → threats,
rebuilt from this machine's own logs, never the node). Each answer carries the current mode. Moved out of
``server.create_app`` as is (engine SDK I3: ``create_app`` only composes).

The person's conversation in those rows (a finding's ``context``; in the Local graph, a threat's ``evidence`` and a
tool call's command too) is sent only as the conversation-text switch allows this caller (BB-134:
``engine.conversation.allows``, the one decision v1's conversation reads take; Blackbox's own page is a paired
browser): otherwise it is emptied, the rows kept whole. v1's Local graph read never sends it.

Usage::

    activity_routes.register(app)
"""

# No ``from __future__ import annotations``: FastAPI must see a handler's ``Request`` annotation as the class itself,
# and that class is imported inside ``register`` (as ``shields_routes.api_routes`` does).

from typing import Any


def register(app: Any) -> None:
    """Add the three activity reads to *app* (a FastAPI app); the mode comes from the app's wiring."""
    from fastapi import Query, Request

    from ... import audit, engine
    from ...kernel.config import mode_answer
    from .. import session_gate

    wiring = engine.Wiring.of(app)

    def shown(request: Request, value: Any, keys: frozenset[str] = audit.CONVERSATION_KEYS) -> Any:
        """*value*, its conversation emptied unless the switch lets this caller see it (module doc)."""
        page = session_gate.paired_browser(request)
        return value if engine.conversation.allows(dashboard_page=page) else audit.without(value, keys)

    @app.get("/api/findings")
    def findings(request: Request, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> Any:
        items = shown(request, audit.read_findings(limit=limit, offset=offset))
        return {
            "mode": mode_answer(wiring.config()),
            "findings": items,
            "total": audit.count_findings(),
        }

    @app.get("/api/audit")
    def audit_events(request: Request, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)) -> Any:
        """Full agent-activity trail: session lifecycle + API + tool-call events."""
        items = shown(request, audit.read_audit(limit=limit, offset=offset))
        return {
            "mode": mode_answer(wiring.config()),
            "entries": items,
            "total": audit.count_audit(),
        }

    @app.get("/api/local-activity")
    def local_activity(request: Request, sessions: int = Query(60, ge=1, le=200)) -> Any:
        """Local threat activity as sessions -> tool calls -> threats.

        Reconstructed from this machine's event logs, never the DKG node.
        """
        data = shown(request, audit.read_local_activity(max_sessions=sessions),
                     audit.CONVERSATION_KEYS | audit.QUOTING_KEYS)
        return {"mode": mode_answer(wiring.config()), **data}
