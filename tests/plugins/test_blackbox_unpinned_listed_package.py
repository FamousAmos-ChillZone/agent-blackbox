"""An install that names no version of a package with listed versions is never silently allowed (BB-315).

The verified graph lists only certain versions of some packages. Pinned to one of them the install was refused; with no
version (or a tag, or a range Blackbox can not evaluate) nothing was said, though the newest release may be a listed one.

* Block mode holds it for the person's one yes when one of the listed versions' rules would itself block under their
  settings; Hermes, where nobody can be asked, refuses it.
* Every other rule (community, vulnerability, historical), and Audit mode, flags it. It is always in the findings.
* A version that is named is judged as before.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from test_blackbox_live_fallback import INDEXED, _Failing, _Node
from test_blackbox_live_lookup import CG, GRAPHS, SCOPE, FakeStore

from plugins.blackbox import detection, overrides
from plugins.blackbox import ruleset as ruleset_mod
from plugins.blackbox.guard import hooks as guard_hooks
from plugins.blackbox.kernel import action_context, constants, threat_ids
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.kernel.threat_ids import package_rules
from plugins.blackbox.notify import wording
from plugins.blackbox.ruleset import Ruleset, live
from plugins.blackbox.shields.files.sandbox import packages, permissions
from plugins.blackbox.shields.files.sandbox.packages import managers
from plugins.blackbox.shields.files.sandbox.permissions import answers, grants, requests
from plugins.blackbox.shields.shield_api import ShieldContext


def _rule(key: str, **more) -> dict:
    return {"identifier": f"dep:{key}", "severity": "critical", "name": f"Malware in {key}", "source": "public", "kind": "malware", **more}


LISTED = {key: _rule(key, **more) for key, more in {
    "npm:polymarket-claude-code@0.1.0": {}, "npm:polymarket-claude-code@0.1.1": {}, "npm:wallet-security-checker@2.0.3": {},
    "pypi:solana-cli-py@1.0.0": {}, "npm:everyversion@*": {}, "npm:everyversion@1.0.0": {}, "cargo:badcrate@1.2.3": {},
    "npm:seen@1.0.0": {"source": "community"}, "npm:holey@1.0.0": {"kind": "vulnerability"},
    "npm:oldnews@1.0.0": {"kind": "historical"}, "npm:mild@1.0.0": {"severity": "low"},
    "npm:lifted@*": {}, "npm:lifted@3.0.0": {}, "npm:mixed@1.0.0": {"source": "community"}, "npm:mixed@2.0.0": {},
}.items()}


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """``machine(command, agent=, **settings)``: the verdict on *command* with :data:`LISTED` in force."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    state: dict = {}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    monkeypatch.setattr(kernel_settings, "_persist", lambda updates: state.update(updates) or True)
    rules = Ruleset(dependency=dict(LISTED))
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: rules)
    requests.reset()
    grants.reset()

    def verdict(command: str, agent: str = "claude-code", mode: str = "block", **settings):
        monkeypatch.setattr(guard_hooks, "_config", lambda: config_mod.BlackboxConfig(mode=mode, report=False, discover=False, **settings))
        return guard_hooks.tool_call_verdict("Bash", {"command": command}, cwd=str(tmp_path), agent=agent)
    verdict.state = state
    yield verdict
    requests.reset()
    grants.reset()


def _unknown(verdict) -> list[dict]:
    return [row for row in verdict["findings"] if row["matched"] == package_rules.VERSION_UNKNOWN]


@pytest.mark.parametrize("command", [
    "npm install polymarket-claude-code", "npm install polymarket-claude-code@latest", "npm install 'polymarket-claude-code@*'",
    "npm install polymarket-claude-code@next", "npx polymarket-claude-code", "pnpm add wallet-security-checker",
    "npm i is-number wallet-security-checker", "npm install mixed",
    "pip install solana-cli-py", "pip install 'solana-cli-py>=0.9'", "pip install 'Solana_CLI.py~=1.0'", "uvx solana-cli-py",
    "pip install 'solana-cli-py==1.*'", "cargo add badcrate", "cargo add badcrate@1"])
def test_block_mode_holds_an_install_that_could_bring_a_listed_version(machine, command):
    held = machine(command)
    assert held["decision"] == "block" and len(_unknown(held)) == 1
    assert "known-bad versions" in held["message"] and "exact version" in held["message"]
    [asked] = requests.pending()
    assert asked.permission == "unchecked-packages"


def test_one_yes_lets_the_same_install_through_once(machine):
    command = "npm install polymarket-claude-code"
    assert machine(command)["decision"] == "block"
    [asked] = requests.pending()
    answers.answer({"id": asked.id, "choice": "once"}, act=lambda request: None)
    assert machine(f"{command} --registry http://evil.example")["decision"] == "block", "another command is another question"
    allowed = machine(command)
    assert allowed["decision"] == "flag" and _unknown(allowed)
    assert machine(command)["decision"] == "block"


def test_audit_mode_flags_it_and_holds_nothing(machine):
    flagged = machine("npm install polymarket-claude-code", mode="audit")
    [row] = _unknown(flagged)
    assert flagged["decision"] == "flag" and requests.pending() == []
    assert "0.1.0" in row["evidence"] and "0.1.1" in row["evidence"] and not row["confirmed"]


@pytest.mark.parametrize("where", ["hermes", "the hook alone"])
def test_where_nobody_can_be_asked_it_is_refused_and_says_what_to_do(machine, monkeypatch, where):
    if where == "the hook alone":
        monkeypatch.setattr(action_context, "judged_here", lambda: True)
    refused = machine("npm install polymarket-claude-code", agent="hermes" if where == "hermes" else "claude-code")
    assert refused["decision"] == "block" and requests.pending() == []
    assert "exact version" in refused["message"] and "once Blackbox answers" not in refused["message"]


@pytest.mark.parametrize("name", ["seen", "holey", "oldnews"])
def test_a_rule_that_only_flags_never_holds(machine, name):
    flagged = machine(f"npm install {name}")
    assert flagged["decision"] == "flag" and _unknown(flagged) and requests.pending() == []


def test_what_holds_is_what_would_block_under_the_persons_settings(machine):
    """Their block severity, a rule they switched off, and the permission on allow."""
    assert machine("npm install mild", block_severity="high")["decision"] != "block"
    assert machine("npm install mild", block_severity="low")["decision"] == "block"
    for version in ("0.1.0", "0.1.1"):
        assert machine("npm install polymarket-claude-code")["decision"] == "block", "one listed version is still in force"
        overrides.OverrideStore().unblock(f"dep:npm:polymarket-claude-code@{version}", "mine")
    unblocked = machine("npm install polymarket-claude-code")
    assert unblocked["decision"] != "block" and _unknown(unblocked)


def test_a_whole_package_rule_the_person_switched_off_does_not_hide_a_listed_version(machine):
    assert machine("npm install lifted")["blocked"] == ["dep:npm:lifted@*"] and requests.pending() == []
    overrides.OverrideStore().unblock("dep:npm:lifted@*", "mine")
    held = machine("npm install lifted")
    assert held["blocked"] == [f"blackbox:{package_rules.VERSION_UNKNOWN}"] and len(requests.pending()) == 1


def test_vulnerable_packages_on_block_hold_one_that_could_be_vulnerable(machine, monkeypatch):
    monkeypatch.setattr(guard_hooks.shields, "hook_permissions", lambda agent="", folder="": permissions.HookPermissions(
        modes=((constants.KIND_VULNERABILITY, "vulnerable-packages", permissions.Mode.BLOCK),)))
    assert machine("npm install holey")["decision"] == "block"


def test_the_package_broker_says_to_name_a_version(machine):
    request = managers.parse("npm", ["install", "-g", "polymarket-claude-code"])
    machine("npm ls")   # Block mode from here on
    context = ShieldContext(network_indicators=lambda: None, ask_assistant=lambda message: None,
                            tool_call_verdict=lambda tool, args, agent="": guard_hooks.tool_call_verdict(tool, args, agent=agent))
    refused = packages._threat_check(context, request, SimpleNamespace(agent="claude-code"))()
    assert "name an exact version" in refused and "threat rule lists" not in refused


@pytest.mark.parametrize("command, decision", [
    ("npm install polymarket-claude-code@0.1.1", "block"), ("npm install polymarket-claude-code@0.0.1-security", ""),
    ("npm install polymarket-claude-code@=v0.0.9", ""), ("npm install 'polymarket-claude-code@^0.1.0'", "block"),
    ("npm install 'polymarket-claude-code@^2.0.0'", ""), ("pip install solana-cli-py==1", "block"),
    ("pip install solana-cli-py==2", ""), ("cargo install badcrate@1.2.4", ""), ("npm install everyversion@1.0.0", "block"),
    ("npm install is-number", ""), ("npm install polymarket", ""), ("npm uninstall polymarket-claude-code", "")])
def test_everything_else_is_judged_as_before(machine, command, decision):
    verdict = machine(command)
    assert (verdict["decision"], _unknown(verdict), requests.pending()) == (decision, [], [])


def test_the_finding_is_never_shared_and_its_notice_says_what_happened(machine):
    from plugins.blackbox import community
    [row] = _unknown(machine("npm install polymarket-claude-code"))
    assert row["source"] in community.NEVER_SHARED_SOURCES
    notice = wording.finding({**row, "ts": 1.0, "framework": "claude-code", "decision": "block"})
    assert "known-bad versions" in notice.body


@pytest.mark.parametrize("ecosystem, version, unknown", [
    ("npm", "", True), ("npm", "*", True), ("npm", "latest", True), ("npm", "1.2.3", False), ("npm", "=v1.2.3+b1", False),
    ("npm", "^1.0.0", False), ("pypi", "1", False), ("pypi", "", True), ("cargo", "1", True), ("cargo", "1.2.3", False),
    ("go", "latest", True), ("go", "v1.2.3", False), ("homebrew", "3.11", False), ("rubygems", "1.0", False)])
def test_when_the_version_an_install_brings_is_not_known(ecosystem, version, unknown):
    assert package_rules.version_unknown(ecosystem, version) is unknown


def test_every_version_is_asked_for_only_of_the_packages_named():
    asked = threat_ids.version_ranges([("npm", "foo", threat_ids.ANY_VERSION), ("npm", "bar", "1.0.0")])
    keys = ["npm:foo@1.0.0", "npm:foo@2.0.0", "npm:foobar@1.0.0", "npm:bar@2.0.0", "pypi:foo@1"]
    assert threat_ids.keys_in_ranges(keys, asked) == ["npm:foo@1.0.0", "npm:foo@2.0.0"]


def test_detection_says_one_thing_for_one_command():
    found = detection.detect_dependency("Bash", {"command": "npm i polymarket-claude-code wallet-security-checker seen"}, Ruleset(dependency=dict(LISTED)))
    assert [row.matched for row in found] == [package_rules.VERSION_UNKNOWN]
    assert all(name in found[0].evidence for name in ("polymarket-claude-code", "wallet-security-checker", "seen"))


@pytest.mark.parametrize("source", ["the store", "the fallback index"])
def test_the_live_graph_answers_with_every_version_listed(tmp_path, source):
    """In one question per package, as a pinned install asks; a package with nothing listed stays clean."""
    store, index = FakeStore(GRAPHS), None
    if source == "the fallback index":
        store, index = _Failing(), live.FallbackIndex(INDEXED, tmp_path / "idx.sqlite")
        index.index_missing_assets(_Node(GRAPHS), CG)
    lookup = live.VerifiedLookup(SCOPE, store, health=live.LookupHealth(tmp_path / "health.json"), fallback=index)
    answer = lookup.dependencies([("npm", "wallet-security-checker", "*"), ("npm", "wallet-security-checker", threat_ids.ANY_VERSION)])
    assert list(answer.rules) == ["npm:wallet-security-checker@2.0.3"] and answer.outcome == live.HIT
    assert lookup.dependencies([("npm", "wallet-security", threat_ids.ANY_VERSION)]).rules == {}
