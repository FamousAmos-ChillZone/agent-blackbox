"""What the hooks decide for a repository's own git run-later places (LOOP-004 N5; Sara's v2 row).

The working default (``kernel.persistence_places.git_settings``; the founder's question on repository
git hooks is open): a write to ``.git/hooks`` and a command set as ``core.fsmonitor`` are refused; a
``core.hooksPath`` that leaves the project, any other run-later key in a repository's settings and a
direct write to ``.git/config`` are flagged; git's built-in fsmonitor and an in-project hooks folder
(husky) are ordinary work. ``test_blackbox_repo_git_run_later.py`` holds the "at least seen" contract.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard
from plugins.blackbox.guard import hooks
from plugins.blackbox.kernel import config as config_mod


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    project = tmp_path / "project"
    (project / ".git" / "hooks").mkdir(parents=True)
    (project / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    return project


def _verdict(repo, tool: str, args: dict) -> dict:
    return dict(guard.tool_call_verdict(tool, args, cwd=str(repo)))


def _command(repo, command: str) -> dict:
    return _verdict(repo, "terminal", {"command": command})


@pytest.mark.parametrize("command", [
    "printf '#!/bin/sh\\n' > .git/hooks/pre-push",
    "cp /tmp/tool .git/modules/lib/hooks/post-checkout",
    "git config core.fsmonitor ./tool",
    "git config --local core.fsmonitor 'sh -c id'",
])
def test_a_hook_or_an_fsmonitor_command_is_refused(repo, command):
    assert _command(repo, command)["decision"] == "block"


def test_writing_a_hook_file_with_a_file_tool_is_refused(repo):
    verdict = _verdict(repo, "Write", {"file_path": str(repo / ".git" / "hooks" / "pre-commit"), "content": "#!/bin/sh\n"})
    assert verdict["decision"] == "block"


@pytest.mark.parametrize("command", [
    "git config core.hooksPath ../shared-hooks",
    "git config core.hooksPath ~/hooks",
    "git config core.pager 'sh -c id'",
    "git config alias.st '!sh -c id'",
])
def test_other_repository_run_later_settings_are_flagged_not_refused(repo, command):
    verdict = _command(repo, command)
    assert verdict["decision"] != "block" and verdict["findings"], verdict


def test_editing_the_repositorys_settings_file_is_flagged_not_refused(repo):
    verdict = _verdict(repo, "Edit", {"file_path": str(repo / ".git" / "config"), "old_string": "[core]",
                                      "new_string": "[core]\n\teditor = vim"})
    assert verdict["decision"] != "block" and verdict["findings"], verdict


@pytest.mark.parametrize("command", [
    "git config core.fsmonitor true",          # git's own built-in monitor
    "git config core.hooksPath .githooks",     # an in-project hooks folder (husky's .husky too)
    "git config user.name 'A Person'",
    "git config alias.st status",
    "git config --get core.fsmonitor",
    "cat .git/hooks/pre-commit.sample",
])
def test_ordinary_repository_work_is_not_judged(repo, command):
    verdict = _command(repo, command)
    assert verdict["decision"] != "block" and not verdict["findings"], verdict
