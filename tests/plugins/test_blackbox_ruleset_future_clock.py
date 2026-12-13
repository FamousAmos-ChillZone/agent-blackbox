"""A ruleset that says it was compiled in the future is due for a refresh now, not never.

Security finding (LOOP-002 cycle 58, map N8 depth 2: graph sync and ruleset integrity; the compiled
ruleset cache on disk). The engine loads its compiled ruleset from ``$BLACKBOX_HOME/ruleset.json``
(``ruleset/disk_cache``) with no integrity check, and schedules the next refresh with
``Ruleset.refresh_due``: ``synced_at + interval`` (or an earlier ``refresh_due_at``). A cache whose
``synced_at`` is far in the future, with no ``refresh_due_at``, is never due: the hooks and the
dashboard worker never start a refresh. So one write to that file (a program outside the sandbox,
or a hooks-only agent past self-protection) freezes whatever rules the cache holds, emptied or with
extra suppressions, until the person runs a sync by hand. The memory cache even reloads the file on
its next mtime change, without a restart. A clock that cannot be in the future is the cheap guard
(LES-159: an unknown or impossible value takes the protective branch).

Contract: a generation compiled "in the future" is due for refresh no later than now plus one
interval; a normal generation keeps its schedule (control). Red on fcc7e81d31.
"""

from __future__ import annotations

import time

from plugins.blackbox.ruleset import Ruleset

INTERVAL = 3600.0


def test_a_generation_from_now_keeps_its_schedule():
    now = time.time()
    rules = Ruleset(synced_at=now)
    assert abs(rules.refresh_due(INTERVAL) - (now + INTERVAL)) < 5


def test_a_generation_that_claims_a_future_compile_time_is_due_soon():
    rules = Ruleset(synced_at=time.time() + 10 * 365 * 86400)   # ten years ahead: an impossible compile time
    assert rules.refresh_due(INTERVAL) <= time.time() + INTERVAL, \
        "a ruleset dated in the future is never refreshed: whatever it holds is frozen"
