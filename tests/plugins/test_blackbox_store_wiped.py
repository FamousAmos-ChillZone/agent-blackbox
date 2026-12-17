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
