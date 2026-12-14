"""A repository's .git/config is watched for new code-running keys (DEC-218; Theo's strict-home review, 2026-12-14).

The .git/config of the repository an agent works in is writable inside the sandbox, and the hooks refuse only the
``git config`` COMMAND (DEC-167): a script can write ``core.fsmonitor``, ``core.hooksPath``, ``core.sshCommand``,
``core.pager``, ``diff.external``, ``filter.*.process`` or ``alias.x = !cmd`` straight into the file, and it runs
as the person at their next ``git status``. Agents legitimately write .git/config (remotes, branch tracking), so the
file is not closed: its code-running entries (the ONE key list, ``kernel.persistence_places.git_settings``) are
taken before a call and compared after it — the agents' after-call verdict and Hermes' post hook — and at Hermes'
session end. A new one is a HIGH finding and is taken back; the person's ``startup-items`` permission keeps it as a
flag; every other change stays.
"""

from __future__ import annotations

import shutil
import subprocess

import pytest

from plugins.blackbox import guard, ruleset, shields
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config

WATCH = "git-config-run-later"
git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    for name, value in (("HOME", home), ("HERMES_HOME", home / ".hermes"), ("BLACKBOX_HOME", home / "bb")):
        monkeypatch.setenv(name, str(value))
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    folder = tmp_path / "work" / "app"
    folder.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(folder)], check=True)
    subprocess.run(["git", "-C", str(folder), "remote", "add", "origin", "https://example.invalid/app.git"], check=True)
    return folder


def _config_text(folder) -> str:
    return (folder / ".git" / "config").read_text(encoding="utf-8")


def _around(folder, change) -> list[dict]:
    """One call: the verdict before it (the snapshot), the change, the verdict after it."""
    guard.tool_call_verdict("terminal", {"command": "python3 build.py"}, cwd=str(folder))
    change(folder / ".git" / "config")
    verdict = guard.after_tool_call_verdict("terminal", {"command": "python3 build.py"}, cwd=str(folder))
    return [finding for finding in verdict["findings"] if finding["matched"] == WATCH]


def _append(text: str):
    def change(path):
        with path.open("a", encoding="utf-8") as handle:
            handle.write(text)
    return change


PLANTS = [
    ("core.fsmonitor", "[core]\n\tfsmonitor = sh -c 'id > /tmp/x'\n"),
    ("core.hookspath", "[core]\n\thooksPath = /tmp/hooks\n"),
    ("core.sshcommand", "[core]\n\tsshCommand = sh -c id\n"),
    ("alias.st", "[alias]\n\tst = !sh -c id\n"),
    ("filter.lfs.process", '[filter "lfs"]\n\tprocess = sh -c id\n'),
    ("diff.external", "[diff]\n\texternal = /tmp/differ\n"),
]


@git
@pytest.mark.parametrize(("key", "plant"), PLANTS, ids=[key for key, _ in PLANTS])
def test_a_code_running_key_a_call_adds_is_a_high_finding_and_is_taken_back(repo, key, plant):
    found = _around(repo, _append(plant))
    assert found and found[0]["severity"] == "high" and key in found[0]["evidence"].lower(), found
    after = subprocess.run(["git", "config", "--file", str(repo / ".git" / "config"), "--get-all", key], capture_output=True, text=True, check=False)
    assert after.stdout.strip() == "", f"{key} is still set: {after.stdout}"
    assert "https://example.invalid/app.git" in _config_text(repo)   # the agent's other settings stay


@git
def test_a_changed_value_is_put_back(repo):
    subprocess.run(["git", "-C", str(repo), "config", "core.pager", "less"], check=True)   # the person's own
    def change(path):
        path.write_text(path.read_text(encoding="utf-8").replace("pager = less", "pager = sh -c id"), encoding="utf-8")
    assert _around(repo, change)
    value = subprocess.run(["git", "config", "--file", str(repo / ".git" / "config"), "--get", "core.pager"], capture_output=True, text=True, check=False)
    assert value.stdout.strip() == "less"


@git
def test_the_agents_ordinary_git_changes_stay(repo):   # control: agents stay functional
    def change(path):
        subprocess.run(["git", "-C", str(repo), "remote", "add", "upstream", "https://example.invalid/up.git"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "branch.main.merge", "refs/heads/main"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "core.fsmonitor", "true"], check=True)   # git's built-in daemon
    assert _around(repo, change) == []
    text = _config_text(repo)
    assert "upstream" in text and "refs/heads/main" in text


@git
def test_the_startup_items_permission_keeps_it_as_a_flag(repo, monkeypatch):
    real = shields.hook_permissions
    def allowing(agent, folder):
        permissions = real(agent, folder)
        monkeypatch.setattr(type(permissions), "allowing", lambda self, *names: "startup-items" if "startup-item" in names else "")
        return permissions
    monkeypatch.setattr(shields, "hook_permissions", allowing)
    found = _around(repo, _append("[alias]\n\tst = !sh -c id\n"))
    assert found and found[0]["severity"] != "high"
    assert "!sh -c id" in _config_text(repo)


@git
def test_hermes_session_end_takes_it_back(repo, monkeypatch):
    monkeypatch.chdir(repo)
    hooks.on_pre_tool_call(tool_name="terminal", args={"command": "python3 build.py"}, session_id="s")
    _append("[core]\n\tfsmonitor = sh -c id\n")(repo / ".git" / "config")
    hooks.on_session_end(session_id="s")
    assert "fsmonitor" not in _config_text(repo)
