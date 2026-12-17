"""A save never changes a sandbox rule it was not asked to change (``permissions.section``): every rule is
written back exactly as it is stored, also one that can not be read at the moment because its project's
folder is a link right now, whichever way the save is made — an "Always" answer, a permission or folder
change, or the whole section through Settings.
"""

from __future__ import annotations

import copy

import pytest

from plugins.blackbox import approvals, shields
from plugins.blackbox.kernel import config as config_mod, settings as kernel_settings
from plugins.blackbox.shields.files import api, sandbox
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import grants, requests

LINKED = {"permission": "docker", "mode": "block", "project": "~/team/shop"}
TOMORROW = {"permission": "a-permission-of-tomorrow", "mode": "block"}
PORTS = {"ports": [5432, 3000], "mode": "block", "permission": "local-ports", "agent": ""}   # readable, in its own spelling
FOLDER = {"path": "~/team/clients", "access": "none"}


@pytest.fixture
def entry(tmp_path, monkeypatch):
    """A stored section whose docker rule and folder rule name places under ``~/team``, a link right now."""
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    (home / "elsewhere" / "shop").mkdir(parents=True)
    (home / "team").symlink_to(home / "elsewhere")
    monkeypatch.setattr(sandbox, "sync", dict)
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code"]}},
                   "agent_sandbox": {"permissions": copy.deepcopy([LINKED, PORTS, TOMORROW]), "folders": [dict(FOLDER)]}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    monkeypatch.setattr(kernel_settings, "_persist", lambda updates: state.update(updates) or True)
    requests.reset()
    grants.reset()
    yield state
    requests.reset()


def _all_there(entry) -> None:
    section = entry["agent_sandbox"]
    for row in (LINKED, PORTS, TOMORROW):
        assert section["permissions"].count(row) == 1, (row, section["permissions"])
    assert section["folders"].count(FOLDER) == 1


def test_an_always_answer_adds_its_rule_and_keeps_the_rest(entry):
    request = requests.raise_request("open-apps", "claude-code", "s-1", "~/work", "x")
    api.API.writes["permission-answer"](None, {"id": request.id, "choice": "always"})
    _all_there(entry)
    assert {"permission": "open-apps", "mode": "allow", "agent": "claude-code", "project": "~/work"} in entry["agent_sandbox"]["permissions"]


@pytest.mark.parametrize("name, body", [
    ("permission-set", {"permission": "open-apps", "mode": "block"}), ("permission-clear", {"permission": "open-apps"}),
    ("folder-set", {"path": "~/other", "access": "none"}), ("folder-clear", {"path": "~/other"})])
def test_each_permission_write_keeps_the_rest(entry, name, body):
    api.API.writes[name](None, body)
    _all_there(entry)


def test_a_rule_the_write_names_does_change(entry):
    api.API.writes["permission-set"](None, {"permission": "local-ports", "mode": "block", "ports": [8080]})
    rows = entry["agent_sandbox"]["permissions"]
    assert PORTS not in rows and {"permission": "local-ports", "mode": "block", "ports": [8080]} in rows and LINKED in rows
    api.API.writes["permission-clear"](None, {"permission": "local-ports"})
    assert [row["permission"] for row in entry["agent_sandbox"]["permissions"]] == ["docker", "a-permission-of-tomorrow"]


def test_the_rule_is_in_force_again_once_its_folder_is_back(entry, tmp_path):
    api.API.writes["permission-set"](None, {"permission": "open-apps", "mode": "block"})
    home = tmp_path.resolve()
    (home / "team").unlink()
    (home / "elsewhere").rename(home / "team")
    assert permissions.decide("docker", "codex", str(home / "team" / "shop")) is permissions.Mode.BLOCK


def test_the_whole_section_through_settings_keeps_them_and_a_looser_one_still_asks(entry):
    approvals.SECTION_JUDGES[shields.AGENT_SANDBOX] = shields.agent_sandbox_weakening
    for rows in ([], [LINKED, PORTS, TOMORROW]):   # as a page that shows only readable rules sends it, and as stored
        result = kernel_settings.write_settings({"agent_sandbox": {"permissions": copy.deepcopy(rows + [{"permission": "docker", "mode": "allow"}]),
                                                                   "folders": []}})
        assert result["ok"], result
        section = entry["agent_sandbox"]
        assert section["permissions"].count(LINKED) == 1 and section["permissions"].count(TOMORROW) == 1 and section["folders"] == [FOLDER]
        loose = {"agent_sandbox": {"permissions": rows + [{"permission": "open-apps", "mode": "allow"}]}}
        verdict = approvals.judge("/api/settings", loose, approvals.Current())
        assert verdict.reasons and not verdict.problems
    refused = kernel_settings.write_settings({"agent_sandbox": {"permissions": [{"permission": "no-such", "mode": "allow"}]}})
    assert not refused["ok"], "a row that is not stored is still read strictly"
