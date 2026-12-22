"""The person's Blackbox settings: ``GET /api/settings`` (the detection policy with its defaults, the shields'
sections and the sharing state that is in effect) and ``POST /api/settings`` (validated server-side, written under
``plugins.entries.blackbox.*``; turning sharing on is the person opting in, and a weakening waits for their
approval through the approvals gate). Moved out of ``server.create_app`` as is (engine SDK I3).

Usage::

    settings_routes.register(app, swr_store)   # swr_store: the node-read cache's store, refreshed after a save
"""

from __future__ import annotations

import logging
from typing import Any, Callable

logger = logging.getLogger(__name__)


def register(app: Any, swr_store: Callable[..., Any]) -> None:
    """Add GET and POST ``/api/settings`` to *app* (a FastAPI app)."""
    from fastapi import Body
    from fastapi.responses import JSONResponse

    from ... import community, shields
    from ...kernel import settings
    from .. import community_routes, shields_routes

    @app.get("/api/settings")
    def get_settings() -> Any:
        """Current user-tunable detection policy (defaults included)."""
        try:
            return shields_routes.with_shields(community_routes.effective_sharing(settings.read_settings()))
        except Exception as exc:  # pragma: no cover - fail open
            logger.debug("blackbox dashboard: read settings failed: %s", exc)
            return JSONResponse({"error": "could not read settings"}, status_code=500)

    @app.post("/api/settings")
    def post_settings(payload: dict[str, Any] = Body(...)) -> Any:
        """Validate + persist detection policy under plugins.entries.blackbox.*.

        Loopback-only; writes are validated server-side in :mod:`settings` so a
        malformed body can't corrupt config.
        """
        try:
            result = community.consent.save_settings(payload, validators=shields.settings_validators())   # turning sharing on = opting in
            if result.get("ok"):
                shields_routes.refresh_after_save(swr_store)
            return JSONResponse(shields_routes.with_shields(community_routes.effective_sharing(result)), status_code=200 if result.get("ok") else 400)
        except Exception as exc:  # health: allow BLE001 -- fail-open boundary moved as is from server.create_app (I3): a 500, never a crash
            logger.debug("blackbox dashboard: write settings failed: %s", exc)
            return JSONResponse({"ok": False, "errors": ["internal error"]}, status_code=500)
