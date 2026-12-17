"""A store that lost the records this machine verified never answers "clean".

A wiped or emptied store answers every lookup with no rows. Until the next refresh compared it, that
read as clean, so a listed package passed. A lookup that finds nothing now asks whether the assets
verified before are still there (``ruleset.live.asset_integrity.missing_from_store``).
"""

from __future__ import annotations

import pytest

from plugins.blackbox.ruleset import live
from plugins.blackbox.ruleset.live import asset_integrity
from tests.plugins.test_blackbox_live_lookup import GRAPHS, PART_A, PART_B, SCOPE
from tests.plugins.test_blackbox_live_lookup_store_tamper import WATCHED, _Node, _quiet_and_fresh, _RealStore, _refresh

pytest.importorskip("rdflib")

UNLISTED = ("npm", "left-pad", "1.3.0")


@pytest.fixture
def verified(monkeypatch):
    """The scope after two refreshes: both assets read twice and believed."""
    if hasattr(asset_integrity, "_all_there"):   # each lookup here asks, none rests on the one before
        monkeypatch.setattr(asset_integrity, "WITNESS_SECONDS", 0.0)
    node = _Node()
    return _refresh(node, _refresh(node, None, GRAPHS), GRAPHS)


def _ask(scope, graphs, package=WATCHED):
    return live.VerifiedLookup(scope, _RealStore(graphs)).dependencies([package])


@pytest.mark.parametrize("left", [{}, {PART_B: GRAPHS[PART_B]}], ids=["wiped", "one asset emptied"])
def test_a_listed_package_is_never_clean_once_its_record_is_wiped(verified, left):
    assert _ask(verified, GRAPHS).outcome == live.HIT
    answer = _ask(verified, left)
    assert answer.outcome == live.COULD_NOT_TELL, "a wiped threat reads as clean"
    assert "gone from the local store" in answer.reason


def test_an_indicator_lookup_in_a_wiped_store_could_not_tell_either(verified):
    assert live.VerifiedLookup(verified, _RealStore({})).iocs(["ioc:domain:unlisted.example"]).outcome == live.COULD_NOT_TELL


def test_an_unlisted_package_is_still_clean_in_a_whole_store(verified):
    assert _ask(verified, GRAPHS, UNLISTED).outcome == live.CLEAN


def test_a_machine_that_has_verified_no_asset_yet_answers_as_before():
    assert _ask(SCOPE, GRAPHS, UNLISTED).outcome == live.CLEAN


def test_a_yes_is_kept_a_few_seconds_and_a_no_never(verified, monkeypatch):
    monkeypatch.setattr(asset_integrity, "WITNESS_SECONDS", 60.0)
    monkeypatch.setattr(asset_integrity, "_all_there", {})

    class _Counting(_RealStore):
        asked = 0

        def select(self, sparql, *, timeout=None):
            self.asked += "EXISTS" in sparql
            return super().select(sparql, timeout=timeout)

    whole, wiped = _Counting(GRAPHS), _Counting({})

    def ask(store):
        return asset_integrity.missing_from_store(store, verified.asset_facts, verified.assertion_graphs)
    assert ask(wiped) and ask(wiped) and wiped.asked == 2, "a no is asked again"
    assert ask(whole) == ask(whole) == ask(whole) == "" and whole.asked == 1


def test_a_wiped_store_raises_the_alarm_the_dashboard_and_status_show(verified, monkeypatch):
    from plugins.blackbox.dashboard.sync_meter import lookup_alarm
    from plugins.blackbox.ruleset.live import health
    _ask(verified, {})
    state = health.HEALTH.read()
    assert "gone from the local store" in state.problem(), "`blackbox status` prints this text"
    assert "gone from the local store" in lookup_alarm.finding(state.reason, state.since)["evidence"]


def test_a_check_the_store_did_not_answer_is_not_clean(verified):
    from plugins.blackbox.kernel.store import StoreAnswer

    class _Slow(_RealStore):
        def select(self, sparql, *, timeout=None):
            return StoreAnswer(None, "timeout") if "EXISTS" in sparql else super().select(sparql, timeout=timeout)
    answer = live.VerifiedLookup(verified, _Slow(GRAPHS)).dependencies([UNLISTED])
    assert (answer.outcome, answer.reason) == (live.COULD_NOT_TELL, "timeout")


# ------------------------------------------------ a refresh of a store that lost its records

ASSETS = [PART_A, PART_B]


def _rules(scope):
    """The compiled generation around *scope*, as every hook and the dashboard ask it."""
    from plugins.blackbox.ruleset import Ruleset
    from tests.plugins.test_blackbox_live_lookup import CG
    return Ruleset(context_graph_id=CG, verified_scope=scope)


def _refreshed(previous, graphs, confirmed):
    from tests.plugins.test_blackbox_live_lookup import CG
    return live.refresh_scope(_Node(), CG, previous=previous, confirmed=confirmed, suppressed=set(), revoked=set(),
                              store=_RealStore(graphs))


def _ask_all(scope, graphs, monkeypatch):
    """The outcomes of a package and an indicator lookup, through the generation."""
    from plugins.blackbox.ruleset.live import answering
    monkeypatch.setattr(answering, "StoreClient", lambda _url: _RealStore(graphs))
    rules = _rules(scope)
    return rules.dependency_rules([WATCHED]).outcome, rules.ioc_rules(["ioc:domain:unlisted.example"]).outcome


def test_a_full_wipe_is_still_not_clean_after_the_next_refresh(verified, monkeypatch):
    """The node's own list is wiped with the rest: it reads as an empty list, not as a failed read."""
    after = _refreshed(verified, {}, [])
    assert after.assertion_graphs == verified.assertion_graphs, "an empty list replaced the verified scope"
    assert _ask_all(after, {}, monkeypatch) == (live.COULD_NOT_TELL, live.COULD_NOT_TELL)
    again = _refreshed(live.VerifiedScope.from_json(after.to_json()), {}, [])      # saved, read back, refreshed again
    assert _ask_all(again, {}, monkeypatch) == (live.COULD_NOT_TELL, live.COULD_NOT_TELL)


def test_after_a_restart_with_the_rule_cache_gone_a_wiped_store_is_not_clean(verified, monkeypatch):
    """The largest list has a file of its own in Blackbox's home."""
    after = _refreshed(None, {}, [])
    assert not after.assertion_graphs
    assert _ask_all(after, {}, monkeypatch) == (live.COULD_NOT_TELL, live.COULD_NOT_TELL)


def test_a_lost_list_raises_the_alarm_without_any_lookup(verified):
    from plugins.blackbox.ruleset.live import health
    for _ in range(health.DEGRADED_AFTER if hasattr(health, "DEGRADED_AFTER") else 3):
        _refreshed(verified, GRAPHS, [])
    assert "its store lost records" in health.HEALTH.read().problem()


def test_the_list_coming_back_ends_it(verified, monkeypatch):
    lost = _refreshed(verified, {}, [])
    back = _refreshed(_refreshed(lost, GRAPHS, ASSETS), GRAPHS, ASSETS)
    assert back.listing_problem == ""
    assert _ask_all(back, GRAPHS, monkeypatch) == (live.HIT, live.CLEAN)


def test_a_list_worn_down_step_by_step_is_compared_with_the_most_it_ever_held(tmp_path, monkeypatch):
    from plugins.blackbox.ruleset.live import first_load
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    assert first_load.listing_lost("g", 100) == ""
    assert [bool(first_load.listing_lost("g", count)) for count in (70, 50, 49, 0)] == [False, False, True, True]
    assert first_load.listing_lost("another graph", 1) == "", "each graph has its own count"


def test_a_refresh_with_a_lost_list_keeps_the_last_good_rules(verified):
    """The rules compiled from the assets (not looked up) must not shrink with the list either."""
    from plugins.blackbox.kernel import constants
    from plugins.blackbox.ruleset import fetching
    from tests.plugins.test_blackbox_live_lookup import CG
    lost = fetching.PartitionListing(graphs=frozenset(), confirmed=())
    assert fetching.fetch_tier(object(), CG, constants.VIEW_VERIFIABLE_MEMORY, listing=lost) is None


def test_with_no_store_to_ask_nothing_is_clean(verified, monkeypatch):
    """The read front is expected but can not be used: the scope has no endpoint."""
    from dataclasses import replace
    assert _ask_all(replace(verified, store_url=""), {}, monkeypatch) == (live.COULD_NOT_TELL, live.COULD_NOT_TELL)


def test_a_graph_whose_node_never_listed_an_asset_answers_as_before(monkeypatch):
    assert _ask_all(_refreshed(None, {}, []), {}, monkeypatch) == (live.CLEAN, live.CLEAN)


# ------------------------------------------------ a lookup that found something else

def test_a_hit_in_the_batch_does_not_make_the_rest_clean(monkeypatch):
    """One asset is left: its package is found, the emptied asset's package is not."""
    monkeypatch.setattr(asset_integrity, "WITNESS_SECONDS", 0.0)
    scope = _refreshed(_refreshed(None, GRAPHS, ASSETS), GRAPHS, ASSETS)
    batch = [("npm", "suppressed-pkg", "1.0.0"), WATCHED]
    assert len(live.VerifiedLookup(scope, _RealStore(GRAPHS)).dependencies(batch).rules) == 2
    answer = live.VerifiedLookup(scope, _RealStore({PART_B: GRAPHS[PART_B]})).dependencies(batch)
    assert answer.outcome == live.COULD_NOT_TELL and list(answer.rules) == ["npm:suppressed-pkg@1.0.0"], "the hit stands"


def test_another_version_of_the_same_package_does_not_make_this_one_clean(verified):
    """The store answers with rows for the package, none of them for the version asked."""
    answer = live.VerifiedLookup(verified, _RealStore({PART_A: GRAPHS[PART_A]})).dependencies([(*WATCHED[:2], "99.0.0")])
    assert answer.outcome == live.COULD_NOT_TELL
