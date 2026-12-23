"""A shield whose saved settings can not be read keeps protecting (security finding
2026-12-22-a-shield-whose-mode-can-not-be-read-read-1f88a1; LES-159, LES-166). Found in review: a corrupt shield
section (not a mapping, a switch that is not true or false) was read as "absent", so the shield ran as OFF — its
protection failed open, silently. Contracts, on a REAL shield (Network Shield) with only the config read faked:

* a section that is there but corrupt is never "off": the shield keeps enforcing the last mode it read well in this
  process (its switch and its lists), marked ``unreadable``;
* with no good read yet, it enforces its protective default: on, with no optional choice;
* each failure is ONE HIGH finding until the shield reads well again (then a new failure is a new one);
* an absent section is still the shield's defaults (no finding), and a readable one reads as written;
* while it can not be read, the dashboard's Save holds a change to it (switching it off) for the person.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1

GOOD = {"shields": {"network-shield": {"enabled": True, "block": ["bad.example"]}}}
CORRUPT = ({"shields": {"network-shield": "not a mapping"}}, {"shields": "not a mapping"},
           {"shields": {"network-shield": {"enabled": "yes", "block": ["bad.example"]}}})


@pytest.fixture()
def entry(monkeypatch):
    """The config entry the shields read, as a test sets it; and a fresh memory of good reads."""
    config, modes = load_blackbox("kernel.config"), load_blackbox("shields.modes")
    current = {"entry": {}}
    monkeypatch.setattr(config, "shield_entry", lambda: current["entry"])
    monkeypatch.setattr(modes, "_LAST_GOOD", {}, raising=False)   # raising=False: the parent had no such memory
    monkeypatch.setattr(modes, "_FAILING", set(), raising=False)
    recorded = []
    monkeypatch.setattr(load_blackbox("audit"), "record", lambda **row: recorded.append(row))
    current["recorded"] = recorded
    return current


def _mode():
    return load_blackbox("shields").snapshot().mode("network-shield")


def _findings(entry):
    return [row for row in entry["recorded"] if row["event"] == "shields.settings_unreadable"]


@pytest.mark.parametrize("corrupt", CORRUPT, ids=["section", "shields", "switch"])
def test_a_corrupt_section_keeps_enforcing_the_last_good_mode(entry, corrupt):
    entry["entry"] = GOOD
    good = _mode()
    assert good.enabled and good.options["block"] == ("bad.example",) and not good.unreadable
    entry["entry"] = corrupt
    kept = _mode()
    assert kept.enabled and kept.options["block"] == ("bad.example",) and kept.unreadable


def test_with_no_good_read_it_enforces_its_protective_default(entry):
    entry["entry"] = CORRUPT[0]
    kept = _mode()
    assert kept.enabled and kept.unreadable


def test_each_failure_is_one_high_finding_until_it_reads_again(entry):
    entry["entry"] = CORRUPT[0]
    _mode(), _mode(), _mode()
    assert len(_findings(entry)) == 1 and _findings(entry)[0]["findings"][0]["severity"] == "high"
    entry["entry"] = GOOD
    _mode()
    entry["entry"] = CORRUPT[0]
    _mode()
    assert len(_findings(entry)) == 2


def test_an_absent_section_is_the_defaults_and_no_finding(entry):
    entry["entry"] = {}
    mode = _mode()
    assert not mode.unreadable and not mode.enabled and _findings(entry) == []


def test_while_it_can_not_be_read_switching_it_off_waits_for_the_person(tmp_path, monkeypatch, entry):
    v1 = build_v1(tmp_path, monkeypatch)
    entry["entry"] = CORRUPT[0]
    answer = v1.client.post("/api/settings", json={"shields": {"network-shield": {"enabled": False}}},
                            headers={"X-Blackbox-Token": v1.token})
    assert answer.status_code == 428, answer.text
