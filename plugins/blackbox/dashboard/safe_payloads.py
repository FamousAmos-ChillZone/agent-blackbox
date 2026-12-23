"""Making community- and graph-derived values safe to serve (the dashboard's one sanitizer).

:func:`safe_text` is THE sanitization for every community-authored string an endpoint serves (LES-001/002) and
:func:`safe_identifier` the one for threat identifiers (tokens the page hands back), with :func:`graph_tier_item`
(one graph page threat): all three live in ``ruleset.browse_page`` (the graph page's, shared with v1) and are bound
here. :func:`sanitized_ledger` serves this node's outbound share ledger through them.
"""

from __future__ import annotations

from typing import Any

from .. import ruleset

#: Moved to ``ruleset.browse_page`` (the graph page's, the dashboard's and v1's): bound here under the names the
#: dashboard's routes read.
MAX_IDENTIFIER_CHARS = ruleset.browse_page.MAX_IDENTIFIER_CHARS
safe_text = ruleset.browse_page.safe_text
safe_identifier = ruleset.browse_page.safe_identifier
graph_tier_item = ruleset.browse_page.graph_tier_item


def sanitized_ledger(limit: int = 50, *, sandbox: bool = False) -> list[dict[str, Any]]:
    """This node's outbound reports ledger, sanitized for serving; *sandbox*: the sandbox lane's
    own ledger (``$BLACKBOX_HOME/sandbox/``), where every share made in sandbox mode is recorded."""
    import contextlib

    from .. import audit as _audit

    rows = []
    try:
        with _audit.sandbox_run() if sandbox else contextlib.nullcontext():
            ledger = _audit.read_share_ledger(limit=limit)
        for row in ledger:
            rows.append({
                "ts": safe_text(row.get("ts"), 32),
                "identifier": safe_identifier(row.get("identifier")),
                "category": safe_text(row.get("category"), 32),
                "severity": safe_text(row.get("severity"), 16),
                "ok": bool(row.get("ok")),
                "outcome": safe_text(row.get("outcome") or ("accepted" if row.get("ok") else "failed"), 32),
            })
    except Exception:  # pragma: no cover - fail open
        return []
    return rows
