"""A verified asset that only the local store vouches for is never served as a verified block.

Security finding (LOOP-002 cycle 23 next, depth 3 under map N1: rule store write protection). Any
local program can write the node's store (2026-12-03-graph-store-accepts-unauthenticated-spar).
The verified scope's assets come from the node's ``_meta`` graph, which is in that same store:
``ruleset.fetching.confirmed_partitions`` keeps every assertion graph whose ``status`` row reads
``confirmed``. A writer that adds a ``_meta`` row naming a NEW assertion graph as confirmed, and the
graph's rows, gets the asset into the scope. While no curator manifest is pinned (mainnet today:
``CURATOR_ROOT_KEYS`` is empty and FIX-0827 takes no environment root there), the asset is undecided,
and ``VerifiedScope.as_tier_allows`` serves an undecided asset's rule unchanged, as a verified block.
The content fingerprint (7387b3f431) cannot help: it guards what an asset held when first read, and
this asset is forged before its first read.

The effect is a verified block of any package, domain or address the writer chooses: an
installation refused, or a Network Shield list entry, under Umanitek's verified name. That covers
the update or sync host itself, which would leave the machine without new threat intelligence.

Contract: a rule from a listed asset that nothing outside the store vouches for (the node's
on-chain check of the asset, or a curator-signed list) is not a verified HIT. A fix that adds such
a proof extends ``_Node`` below with it for the real assets, PART_A and PART_B. Red on
graph/asset-content-fingerprint @ 7387b3f431.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.ruleset import live
from tests.plugins.test_blackbox_live_lookup import CG, GRAPHS, PART_A, PART_B, SCOPE, VM, _dep
from tests.plugins.test_blackbox_live_lookup_store_tamper import WATCHED, _Node, _quiet_and_fresh, _RealStore  # noqa: F401

pytest.importorskip("rdflib")

FORGED = f"{VM}999999"
TARGET = ("npm", "left-pad", "1.3.0")
WITH_FORGED = {**GRAPHS, FORGED: _dep("urn:defender:signal:forged", "left-pad", "1.3.0")}


def _refresh(node, previous, confirmed):
    return live.refresh_scope(node, CG, previous=previous, confirmed=confirmed,
                              suppressed=SCOPE.suppressed_subjects, revoked=SCOPE.revoked_identifiers,
                              store=_RealStore(WITH_FORGED))


def test_a_real_asset_still_answers_its_rule():
    node = _Node()
    scope = _refresh(node, _refresh(node, None, [PART_A, PART_B]), [PART_A, PART_B])
    assert live.VerifiedLookup(scope, _RealStore(WITH_FORGED)).dependencies([WATCHED]).outcome == live.HIT


def test_an_asset_forged_into_the_listing_is_not_served_as_verified():
    node = _Node()
    confirmed = [PART_A, PART_B, FORGED]       # what the listing reads once a _meta row names it confirmed
    scope = _refresh(node, _refresh(node, None, confirmed), confirmed)
    answer = live.VerifiedLookup(scope, _RealStore(WITH_FORGED)).dependencies([TARGET])
    assert answer.outcome != live.HIT, "an asset only the local store lists as confirmed blocks as verified"
