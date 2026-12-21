"""The packages' public entries the engine's v1 handlers call (engine SDK inside track I1; the PM's decision
2026-12-21): each lifted out of a dashboard handler with NO behaviour change — the old route answers exactly
what the entry gives.

Contracts (one block per entry):
- ``attach.agents()``: every agent target Blackbox can attach to, as ``/api/attach-targets`` lists them (a
  Hermes and an OpenClaw row even when neither is found, with the reason); ``attach.AgentRescan`` is the
  dashboard's sweep, now owned by ``attach``;
- ``ruleset.lookup_value(value)``: what the threat graph says about one exact value — the IOC types it can be
  (a domain, an address, a URL…) or a package ``eco:name@version`` — through the compiled ruleset (the live
  lookup first, the compiled rules after); "could not tell" is said, never read as clean; a value that is
  none of these is clean without a lookup.
"""

from __future__ import annotations

import pytest

from _blackbox_loader import load_blackbox


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    from fastapi.testclient import TestClient
    app = load_blackbox("dashboard.server").create_app()
    return TestClient(app, base_url="http://127.0.0.1:9700")   # never `with` (LES-PENDING-c7e5f0)


# -- attach ---------------------------------------------------------------------------------------------------
def test_attach_agents_lists_both_kinds_even_when_none_is_found(monkeypatch):
    attach = load_blackbox("attach")
    monkeypatch.setattr(attach, "attach_all", lambda **_: {})
    rows = attach.agents()
    assert [(row["kind"], row["available"], bool(row["disabled_reason"])) for row in rows] == [
        ("hermes", False, True), ("openclaw", False, True)]


def test_attach_agents_marks_each_found_target(monkeypatch):
    attach = load_blackbox("attach")
    found = {"hermes": [{"kind": "hermes", "target": "/h"}], "openclaw": [{"kind": "openclaw", "target": "", "error": "x"}]}
    monkeypatch.setattr(attach, "attach_all", lambda hermes=True, openclaw=True, **_: {
        key: [dict(row) for row in rows] for key, rows in found.items() if (hermes if key == "hermes" else openclaw)})
    monkeypatch.setattr(attach, "is_protected", lambda row: row["target"] == "/h")
    rows = attach.agents()
    assert [(row["kind"], row["protected"], row["available"]) for row in rows] == [
        ("hermes", True, True), ("openclaw", False, False)]
    assert rows[1]["disabled_reason"] == "x"


def test_the_attach_targets_route_answers_what_the_entry_gives(client, monkeypatch):
    attach = load_blackbox("attach")
    monkeypatch.setattr(attach, "attach_all", lambda **_: {})
    assert client.get("/api/attach-targets").json() == {"targets": attach.agents()}


def test_the_dashboards_rescan_is_attachs():
    assert load_blackbox("dashboard.agent_coverage_routes").AgentRescan is load_blackbox("attach").AgentRescan


# -- ruleset ------------------------------------------------------------------------------------------------
class _Rules:
    """A ruleset standing in for the compiled one: the identifiers it has rules for, and its outcome."""

    def __init__(self, rules, outcome="hit"):
        self.rules, self.outcome, self.asked = rules, outcome, []

    def _answer(self, keys):
        live = load_blackbox("ruleset").live
        found = {key: self.rules[key] for key in keys if key in self.rules}
        return live.LookupAnswer(found, self.outcome if found or self.outcome == live.COULD_NOT_TELL else live.CLEAN)

    def ioc_rules(self, identifiers):
        self.asked.append(list(identifiers))
        return self._answer(identifiers)

    def dependency_rules(self, candidates):
        self.asked.append(list(candidates))
        ids = load_blackbox("kernel.threat_ids")
        return self._answer([ids.dependency_key(*candidate) for candidate in candidates])


def _with_rules(monkeypatch, rules):
    ruleset = load_blackbox("ruleset")
    monkeypatch.setattr(ruleset, "get", lambda config=None: rules)
    return ruleset


def test_a_listed_domain_is_found_with_its_rule(monkeypatch):
    ids = load_blackbox("kernel.threat_ids")
    key = ids.ioc_identifier("domain", "Evil.Example")
    ruleset = _with_rules(monkeypatch, _Rules({key: {"title": "a drainer", "severity": "critical"}}))
    answer = ruleset.lookup_value("evil.example")
    assert answer.found and answer.outcome == "hit" and answer.identifier == key
    assert answer.rule["title"] == "a drainer"


def test_a_package_is_looked_up_as_a_dependency(monkeypatch):
    ids = load_blackbox("kernel.threat_ids")
    key = ids.dependency_key("npm", "left-pad", "1.3.0")
    ruleset = _with_rules(monkeypatch, _Rules({key: {"title": "malware"}}))
    answer = ruleset.lookup_value("npm:left-pad@1.3.0")
    assert answer.found and answer.rule["title"] == "malware"


def test_could_not_tell_is_said_never_clean(monkeypatch):
    live = load_blackbox("ruleset").live
    ruleset = _with_rules(monkeypatch, _Rules({}, outcome=live.COULD_NOT_TELL))
    answer = ruleset.lookup_value("evil.example")
    assert not answer.found and answer.outcome == live.COULD_NOT_TELL


def test_a_value_that_is_no_indicator_is_clean_without_a_lookup(monkeypatch):
    rules = _Rules({})
    ruleset = _with_rules(monkeypatch, rules)
    answer = ruleset.lookup_value("   ")
    assert not answer.found and answer.outcome == "clean" and rules.asked == []
