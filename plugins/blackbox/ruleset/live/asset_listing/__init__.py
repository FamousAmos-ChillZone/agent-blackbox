"""Which verified assets a node's list is believed to hold: every asset it listed before, unless a
drop is proven.

A published asset stays published, so an asset that leaves the node's list is a store that lost its
records until something proves otherwise: the node listing it again, a full sync that STARTED after
the asset was first missed, with the same assets still missing (``first_load.completed_since``:
reconcile passes, never a reading of "nothing pending"), or the person's own
``blackbox accept-listing``, approved like any change that weakens protection (:func:`accept_all`).
A list with no asset, when assets were listed before, is a read that failed, never the node's list
(BB-096): a node that denies the query (starting, the graph not yet held) answers with an empty list.
The assets believed listed stay, any drop already on record stays raised, and nothing is recorded;
with no earlier scope to carry them (the rule cache gone), lookups could not tell (:data:`NOT_READ`).
An asset the node still lists under any status (``still_listed``: its reply holds the asset, not as
confirmed) is never proven gone, by full syncs or by the person's acceptance (BB-097: after a node
restart the Mac's node listed 264 assets without "confirmed", and a full sync would have taken
them out of the scope though the node holds them); the alarm stays until it reads confirmed again.
Until then the assets known before stay in the scope and every lookup could not tell, with the
lookup alarm raised: one asset gone is enough (review 2026-12-18: 275 of 565 gone from the store
and the list read "clean" under the earlier rule of half).

The record, :data:`LISTING_NAME` in Blackbox's home, is per graph: ``assets`` (every asset believed
listed), and while some are missing ``missing`` (which), ``missing_since`` and ``accepted`` (what
the person accepted). It outlives the rule cache, so a restart with the cache gone still compares.
A record from before (a bare count) is read as that count: a list under half of it is lost.

Usage::

    assets, problem = asset_listing.believed(graph, known=previous_assets, listed=node_list)   # problem "" = believed
    asset_listing.lost(graph, node_list)        # the same check, for a read that keeps the last good rules
    asset_listing.accept_all()                  # the dashboard, once the person approved it
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Optional, Sequence

from ....kernel import constants
from ....kernel.bounded_files import atomic_write, read_json_object
from .. import first_load, health

logger = logging.getLogger(__name__)

#: ``{graph: {"assets": [...], ...}}`` (module doc), under Blackbox's home.
LISTING_NAME = "verified-listing.json"
#: What the person runs to accept a drop the node has not proven.
ACCEPT_COMMAND = "blackbox accept-listing"
#: A record from before kept only a count: a list under this share of it lost records.
OLD_COUNT_FRACTION = 0.5
#: How many missing assets a message names.
NAMED = 3
#: Why a list is not believed when it holds no asset and assets were listed before (BB-096).
NOT_READ = ("the node answered with no verified asset after listing some, and no earlier list of them is at hand: "
            "lookups could not tell until it lists them again")


def believed(graph: str, known: frozenset[str], listed: Optional[Sequence[str]],
             still_listed: frozenset[str] = frozenset()) -> tuple[frozenset[str], str]:
    """``(the assets to go on with, why the list was not believed)``: *listed* (None = not read: *known*;
    empty after assets were listed: not read either, the assets believed listed, BB-096), or *known* with
    whatever it adds while assets are missing, which raises the lookup alarm."""
    if listed is None:
        return known, ""
    entry = _record(graph)
    if _not_read(entry, known, listed):
        logger.info("blackbox: the node's verified asset list came back empty after listing assets: not read")
        standing = _reason(entry["missing"]) if entry.get("missing") else ("" if known else NOT_READ)
        return known | entry.get("assets", frozenset()), standing
    was_missing = bool(missing(graph))
    reason = lost(graph, listed, known, still_listed)
    if not reason:
        if was_missing:
            health.HEALTH.record(True)   # the alarm ends with the drop proven, not at the breaker's next probe
        return frozenset(listed), ""
    logger.warning("blackbox: SECURITY %s", reason)
    health.HEALTH.record(False, reason, store_answers=True)   # the store answers: an alarm, never the breaker (BB-095)
    return known | _record(graph).get("assets", frozenset()) | frozenset(listed), reason


def lost(graph: str, listed: Sequence[str], known: frozenset[str] = frozenset(),
         still_listed: frozenset[str] = frozenset()) -> str:
    """Why the node's list *listed* (its confirmed assets) of *graph* is not believed ("" = it is), with
    *still_listed* every asset the node lists under any status. Records what it saw."""
    if not graph:
        return ""
    entry = _record(graph)
    if _not_read(entry, known, listed):
        return NOT_READ   # nothing recorded: the next list is compared with everything listed before
    now_listed = frozenset(listed)
    before = entry.get("assets", frozenset()) | known
    missing = before - now_listed
    if entry.get("count") and len(now_listed) < entry["count"] * OLD_COUNT_FRACTION:
        missing = missing or frozenset({f"{entry['count'] - len(now_listed)} not named"})
    if not missing or (not missing & still_listed and _proven(graph, entry, missing)):
        if missing:
            logger.info("blackbox: %d verified asset(s) left the node's list, proven: %s", len(missing), _names(missing))
        _save(graph, {"assets": sorted(now_listed if missing else before | now_listed)}, entry)
        return ""
    since = entry["missing_since"] if entry.get("missing") == missing and entry.get("missing_since") else time.time()
    _save(graph, {**_plain(entry), "assets": sorted(before), "missing": sorted(missing), "missing_since": since,
                  **({"accepted": sorted(entry["accepted"])} if entry.get("accepted") else {})}, entry)
    return _reason(missing)


def _reason(missing: frozenset[str]) -> str:
    return (f"{len(missing)} verified asset(s) the node listed before are no longer in its list ({_names(missing)}): its "
            f"store may have lost records. Lookups could not tell until the node finishes a full sync without them, "
            f"or you run `{ACCEPT_COMMAND}`")


def _not_read(entry: dict[str, Any], known: frozenset[str], listed: Sequence[str]) -> bool:
    """True when *listed* holds no asset although some were listed before (module doc, BB-096)."""
    return not listed and bool(entry.get("assets") or entry.get("count") or known)


def missing(graph: str) -> frozenset[str]:
    """The assets of *graph* now missing from the node's list ({} = none)."""
    return _record(graph).get("missing", frozenset())


def accept_all() -> int:
    """The person accepted that the assets now missing from every graph's list are gone: the next
    refresh believes the lists. Returns how many. Only after the person's approval (``approvals``)."""
    record = read_json_object(_path()) or {}
    total = 0
    for graph in sorted(record):
        entry = _record(graph)
        if entry.get("missing"):
            _save(graph, {**_plain(entry), "assets": sorted(entry["assets"]), "missing": sorted(entry["missing"]),
                          "accepted": sorted(entry["missing"])}, entry, strict=True)
            total += len(entry["missing"])
    return total


def _proven(graph: str, entry: dict[str, Any], missing: frozenset[str]) -> bool:
    """True when the same *missing* assets were missed before, and since then the node finished a full
    sync, or the person accepted exactly them."""
    if missing <= entry.get("accepted", frozenset()):
        return True
    return entry.get("missing") == missing and first_load.completed_since(graph, float(entry.get("missing_since") or 0))


def _names(assets: frozenset[str]) -> str:
    shown = ", ".join(sorted(assets)[:NAMED])
    return shown + (f" and {len(assets) - NAMED} more" if len(assets) > NAMED else "")


def _path():
    return constants.blackbox_home() / LISTING_NAME


def _record(graph: str) -> dict[str, Any]:
    """*graph*'s entry, its lists as frozensets; a bare count from before as ``{"count": n}``."""
    value = (read_json_object(_path()) or {}).get(graph)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return {"count": int(value)}
    if not isinstance(value, dict):
        return {}
    entry = {key: frozenset(str(item) for item in value.get(key) or () if isinstance(item, str))
             for key in ("assets", "missing", "accepted")}
    entry["missing_since"] = value.get("missing_since") if isinstance(value.get("missing_since"), (int, float)) else 0
    return entry


def _plain(entry: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in entry.items() if key in ("missing_since",)}


def _save(graph: str, new: dict[str, Any], entry: dict[str, Any], strict: bool = False) -> None:
    """Put *new* on record for *graph* when it differs from *entry*. A disk that refuses: the check
    still answers (a WARNING), except for the person's acceptance (*strict*), which must not be lost."""
    old = {key: sorted(value) if isinstance(value, frozenset) else value for key, value in entry.items() if value}
    if {key: value for key, value in new.items() if value} == old:
        return
    record = read_json_object(_path()) or {}
    try:
        atomic_write(_path(), json.dumps({**record, graph: new}, sort_keys=True))
    except OSError:
        if strict:
            raise
        logger.warning("blackbox: could not record the verified assets the node lists", exc_info=True)
