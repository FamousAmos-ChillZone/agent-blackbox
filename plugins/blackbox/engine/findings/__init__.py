"""The engine's reads about one stored finding that are not conversation text (DEC-324): the watch rule a finding
suggests (``watch.watch_suggestion``, ``GET /api/v1/findings/occurrences/{id}/watch``).

Usage::

    from plugins.blackbox.engine import findings
    findings.watch_suggestion(occurrence)   # a WatchSuggestion, or None for no such occurrence
"""

from __future__ import annotations

from .watch import NOTHING, watch_suggestion

__all__ = ["NOTHING", "watch_suggestion"]
