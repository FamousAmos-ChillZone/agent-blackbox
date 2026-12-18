"""``POST /api/verified/accept-listing`` — the person accepts that the verified assets now missing
from the DKG node's list are gone (``ruleset.live.asset_listing.accept_all``).

The route is gated (``approvals.weakening``): the approval gate, innermost behind the browser
boundary, holds it until the person confirms, so this handler runs only after their yes. It answers
``{"accepted": n}``; the next refresh believes the list (it comes early while assets are missing).
"""

from __future__ import annotations

import logging
from typing import Any

from ... import ruleset

logger = logging.getLogger(__name__)

ROUTE = "/api/verified/accept-listing"


def register(app: Any, _swr: Any = None) -> None:
    @app.post(ROUTE)
    def accept_listing() -> Any:
        accepted = ruleset.live.asset_listing.accept_all()
        logger.warning("blackbox: the person accepted that %d verified asset(s) missing from the node's list are gone", accepted)
        return {"accepted": accepted}
