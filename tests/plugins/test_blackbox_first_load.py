"""A package the verified graph has no row for is not "clean" while the graph's first download
is still running (BB-012).

A fresh 4 GB Linux machine was still downloading the graph after hours; the copy it held had no
row yet for a known-malicious npm package, the live lookup read that as clean, and the install
passed with no finding. Whoever watches the node (the dashboard's sync meter) now records that
the first download is unfinished, and the lookup answers "could not tell" on that evidence — the
same MEDIUM ``package-unchecked`` finding and Block-mode hold as a store that did not answer
(FIX-0619). Once a pass comes back with nothing left, the graph is loaded for good.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from plugins.blackbox import detection, ruleset
from plugins.blackbox.dashboard import sync_meter
from plugins.blackbox.guard import hooks as guard_hooks
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import constants
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.ruleset import Ruleset
from plugins.blackbox.ruleset.live import first_load
from plugins.blackbox.ruleset.live.lookup import CLEAN, HIT, LookupAnswer
from plugins.blackbox.shields.files.sandbox.permissions import grants, requests
from plugins.blackbox.sync.progress import RecoveryBacklog

GRAPH = "did:dkg:otp/0xverified/1"
INSTALL = {"command": "npm install flatmap-stream@0.1.1"}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    return tmp_path / "bb"


def _answering(monkeypatch, answer: LookupAnswer) -> Ruleset:
    """A ruleset whose store answers *answer* (a scope is built and the store is up)."""
    rules = Ruleset(context_graph_id=GRAPH)
    monkeypatch.setattr(Ruleset, "live_lookup", lambda self: SimpleNamespace(dependencies=lambda candidates: answer))
    return rules


def _unchecked(findings) -> list:
    return [f for f in findings if f.matched == constants.UNCHECKED_PACKAGE]


def test_no_row_in_a_graph_still_downloading_is_not_checked_and_a_loaded_graph_is_clean(home, monkeypatch):
    rules = _answering(monkeypatch, LookupAnswer({}, CLEAN))
    assert _unchecked(detection.detect_dependency("terminal", INSTALL, rules)) == []      # nobody said it is loading
    first_load.note(GRAPH, pending=212, held=353)
    [found] = _unchecked(detection.detect_dependency("terminal", INSTALL, rules))
    assert found.severity == "medium" and "still downloading" in found.title and "flatmap-stream" in found.evidence
    first_load.note(GRAPH, pending=0, held=565)
    assert _unchecked(detection.detect_dependency("terminal", INSTALL, rules)) == []      # the whole graph answered


def test_block_mode_refuses_the_reported_install_at_32_of_2815_assets_and_allows_it_once_loaded(home, monkeypatch):
    """BB-012 end to end, with the report's own numbers (Mac VM, 2026-12-03, ~20 min after setup:
    the node held 32 of the graph's 2,815 assets and had no row yet for flatmap-stream; Claude Code's
    ``npm install flatmap-stream@0.1.1`` was ALLOWED in Block mode). The meter's note for that
    reading reaches the hook's verdict: refused until the person allows it. Once the node holds the
    whole graph the same no-row answer is clean and nothing is held."""
    state: dict = {}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    monkeypatch.setattr(kernel_settings, "_persist", lambda updates: state.update(updates) or True)
    monkeypatch.setattr(guard_hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    rules = _answering(monkeypatch, LookupAnswer({}, CLEAN))          # a scope is built; the store has no row
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: rules)
    requests.reset()
    grants.reset()
    try:
        first_load.note(GRAPH, pending=2815 - 32, held=32)             # what the meter saw then
        loading = guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")
        assert loading["decision"] == "block", loading
        assert any(row["matched"] == constants.UNCHECKED_PACKAGE for row in loading["findings"])

        first_load.note(GRAPH, pending=0, held=2815)                   # the whole graph is held
        loaded = guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")
        assert loaded["decision"] != "block", loaded
    finally:
        requests.reset()
        grants.reset()


def test_a_hit_found_while_downloading_still_stands(home, monkeypatch):
    key = "npm:flatmap-stream@0.1.1"
    rule = {"identifier": "dep:npm:flatmap-stream@0.1.1", "severity": "critical", "source": "public", "title": "malicious"}
    rules = _answering(monkeypatch, LookupAnswer({key: rule}, HIT))
    first_load.note(GRAPH, pending=212, held=353)
    answer = rules.dependency_rules([("npm", "flatmap-stream", "0.1.1")])
    assert not answer.known and answer.rules == {key: rule}


def test_loaded_is_for_good_and_only_fresh_positive_evidence_holds(home):
    assert not first_load.still_loading(GRAPH)                                    # no record: as before
    assert first_load.note(GRAPH, pending=None, held=10) == ""                    # unknown writes nothing
    assert first_load.note(GRAPH, pending=0, held=0) == ""                        # the node has not looked yet
    assert first_load.note(GRAPH, pending=40, held=10, now=1_000.0) == first_load.LOADING
    assert first_load.still_loading(GRAPH, now=1_000.0 + first_load.FRESH_SECONDS - 1)
    assert not first_load.still_loading(GRAPH, now=1_000.0 + first_load.FRESH_SECONDS + 1)   # nobody watching any more
    assert not first_load.still_loading("did:dkg:another/graph", now=1_001.0)
    assert first_load.note(GRAPH, pending=0, held=50, now=2_000.0) == first_load.LOADED
    assert first_load.note(GRAPH, pending=3, held=50, now=2_100.0) == first_load.LOADED      # an update, not a first download
    assert not first_load.still_loading(GRAPH, now=2_100.0)


def test_a_record_that_is_not_ours_to_trust_reads_as_no_record(home):
    (home / first_load.NOTE_NAME).write_text(json.dumps({"graph": GRAPH, "state": "loading", "at": "soon"}), encoding="utf-8")
    assert not first_load.still_loading(GRAPH)
    (home / first_load.NOTE_NAME).write_text("not json", encoding="utf-8")
    assert not first_load.still_loading(GRAPH)
    assert first_load.note(GRAPH, pending=5, held=1) == first_load.LOADING and first_load.still_loading(GRAPH)


def test_the_sync_meter_records_what_it_sees(home, monkeypatch):
    totals = ruleset.DownloadTotals(assets=353, triples=9_000_000)
    monkeypatch.setattr(ruleset, "verified_download_totals", lambda client, cg, timeout=None: totals)
    monkeypatch.setattr(ruleset, "verified_progress", lambda cg: None)
    monkeypatch.setattr(sync_meter, "read_recovery_backlog",
                        lambda dkg_home, cg: RecoveryBacklog(pending=212, logged_at="2026-12-04 01:00:00", head=565))
    cfg = SimpleNamespace(context_graph_id=GRAPH, dkg_url="http://127.0.0.1:9320", dkg_home=str(home))
    sync_meter.read_sync_meter(cfg, node_reachable=True, verified_rules=0)
    assert first_load.still_loading(GRAPH)
    monkeypatch.setattr(sync_meter, "read_recovery_backlog",
                        lambda dkg_home, cg: RecoveryBacklog(pending=0, logged_at="2026-12-04 09:00:00", head=353))
    sync_meter.read_sync_meter(cfg, node_reachable=True, verified_rules=0)
    assert not first_load.still_loading(GRAPH)
