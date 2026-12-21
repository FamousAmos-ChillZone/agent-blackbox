"""The engine's side of the error contract: the stable codes, and the envelope every failed v1 answer carries.

Usage (the v1 handlers, P4)::

    body = error_body("agent_cannot_change", "an agent can not change settings", request_id=rid,
                      base_url="http://127.0.0.1:9700")
    return JSONResponse({"error": dataclasses.asdict(body)}, status_code=403)

``doc_url`` is never empty: it is the engine's own help page for the code (``/docs/errors/<code>``, served
offline by the dashboard's docs pages). The clients map each of :data:`CODES` to one error class; a test keeps
the engine's list and both clients' tables equal.
"""

from __future__ import annotations

from typing import Mapping, Optional

from .models import ErrorBody

DOC_PATH = "/docs/errors/"
#: Every code a v1 answer may carry (design §5.3). Adding one: add it here, in both clients' tables, and a page.
CODES = ("engine_unavailable", "engine_identity_unproven", "engine_too_old", "not_authorized", "scope_refused",
         "agent_cannot_change", "caller_unverified", "approval_denied", "approval_expired", "not_found", "invalid_request", "query_limit",
         "too_large", "rate_limited", "graph_unavailable", "internal")
#: The codes a caller may retry as they are.
RETRYABLE = frozenset({"engine_unavailable", "rate_limited", "graph_unavailable"})


def error_body(code: str, message: str, *, request_id: str, base_url: str,
               details: Optional[Mapping[str, str]] = None) -> ErrorBody:
    """The envelope's body for *code* (one of :data:`CODES`; anything else is ``internal``)."""
    code = code if code in CODES else "internal"
    return ErrorBody(code=code, message=message, doc_url=base_url.rstrip("/") + DOC_PATH + code, request_id=request_id,
                     retryable=code in RETRYABLE, details=dict(details or {}))


__all__ = ["CODES", "DOC_PATH", "RETRYABLE", "error_body"]
