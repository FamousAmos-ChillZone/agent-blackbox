"""A verified asset whose content changed in the local store after it was read is never answered as clean or as verified.

Security finding (LOOP-002 cycle 4, depth under map N1; extends 2026-12-03-graph-store-accepts-
unauthenticated-spar and cycle 1's 2026-12-12-rule-store-write-guard-e7-is-passed-by-a): any local
program can send SPARQL UPDATE to the node's store. The live lookup trusts a verified asset by its
graph NAME only (``VerifiedScope.assertion_graphs``). The facts it recorded when it first read the
asset (``AssetFacts.counts``) are never compared with the store again. So:

* a writer that DELETES one verified rule makes the check answer CLEAN: the package installs, and
  nothing tells the person the graph was cut;
* a writer that INSERTS a rule into an asset whose tier is legacy BLOCK or not yet decided gets it
  served at full blocking strength, as "verified".

Contract: once an asset's recorded facts disagree with what the store holds for it, a lookup in it
answers COULD_NOT_TELL (pre-action events then refuse, LES-PENDING-d0a9dd), never CLEAN and never a
verified HIT. Red on fcc7e81d31. The scope here is built by hand with the facts recorded at first read; a
fix that compares facts at refresh instead of at lookup builds it through the refresh, under the
same three assertions.

``_fresh_lookup_health`` is imported for its autouse effect (each test gets its own lookup health).
"""

from __future__ import annotations

import dataclasses

from plugins.blackbox.ruleset import live
from plugins.blackbox.ruleset.live.asset_facts import AssetFacts, AssetTier
from tests.plugins.test_blackbox_live_lookup import GRAPHS, PART_A, PART_B, SCOPE, FakeStore, _dep, _fresh_lookup_health

#: PART_A as it was read: two dependency rules and one IOC.
PART_A_FACTS = AssetFacts(counts={"dependency": 2, "dependency:npm": 2, "ioc": 1}, tier=AssetTier.BLOCK)
PINNED = dataclasses.replace(SCOPE, asset_facts={PART_A: PART_A_FACTS, PART_B: AssetFacts()})
WATCHED = ("npm", "wallet-security-checker", "2.0.3")


def _without(subject: str) -> dict:
    return {**GRAPHS, PART_A: [triple for triple in GRAPHS[PART_A] if triple[0] != subject]}


def test_the_untouched_store_still_answers_the_rule():
    """The known-good case: the facts and the store agree, so the rule is a HIT."""
    assert live.VerifiedLookup(PINNED, FakeStore(GRAPHS)).dependencies([WATCHED]).outcome == live.HIT


def test_a_verified_rule_deleted_from_the_store_is_not_answered_clean():
    answer = live.VerifiedLookup(PINNED, FakeStore(_without("urn:defender:signal:a1"))).dependencies([WATCHED])
    assert answer.outcome != live.CLEAN, "a rule cut out of the local store reads as a clean package"


def test_a_rule_inserted_into_a_verified_asset_is_not_served_as_verified():
    forged = {**GRAPHS, PART_A: GRAPHS[PART_A] + _dep("urn:defender:signal:forged", "left-pad", "1.3.0")}
    answer = live.VerifiedLookup(PINNED, FakeStore(forged)).dependencies([("npm", "left-pad", "1.3.0")])
    assert answer.outcome != live.HIT, "a rule written into the local store is served as a verified block"
