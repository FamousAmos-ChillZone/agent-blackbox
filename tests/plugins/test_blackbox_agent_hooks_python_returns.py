"""The hooks' Python goes away and comes back, or the launcher is an older one: checking is whole again within one look,
with "Protect new agents automatically" off too (macOS live round, 1.10.0).

BB-326: a look during the gap wrote the launcher, and the record of whom the sender check believes, without the base
interpreter. Once it was back the launcher ran the virtual environment's own path, no hook was believed any more, and
every refusal went unrecorded, through a dashboard restart too.
BB-327: after an upgrade only the sweep rewrote the launcher, and the sweep runs only with automatic protection on.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from plugins.blackbox import agent_hooks, audit
from plugins.blackbox.agent_hooks import judge_python
from plugins.blackbox.agent_hooks.launcher import unchecked
from plugins.blackbox.agent_hooks.observe import sender
from plugins.blackbox.agent_hooks.protect import hook_watch
from plugins.blackbox.kernel.agent_hosts import runner_record
from plugins.blackbox.notify import wording


class Engine:
    """An engine whose environment's ``bin/python3`` links to a base interpreter that can go away."""

    def __init__(self, folder: Path) -> None:
        self.base, self.venv = folder / "base" / "bin" / "python3.14", folder / "venv" / "bin" / "python3"
        for python in (self.base, self.venv):
            python.parent.mkdir(parents=True)
        self.base.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
        self.base.chmod(0o755)
        self.venv.symlink_to(self.base)
        self.aside = self.base.with_name("aside")

    def goes(self) -> None:
        self.base.rename(self.aside)

    def comes_back(self) -> None:
        self.aside.rename(self.base)


@pytest.fixture
def engine(tmp_path, monkeypatch) -> Engine:
    """Claude Code hooked, automatic protection off, one look made with every Python there."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes-home"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox-home"))
    (tmp_path / "home" / ".claude").mkdir(parents=True)
    made = Engine(tmp_path)
    monkeypatch.setattr(judge_python, "judgement_pythons", lambda: [str(made.venv)])   # cached for the process, as the real one
    assert agent_hooks.set_protection("claude-code", True)["ok"]
    agent_hooks.keep_hooks()
    assert _believed() == ""
    return made


def _believed() -> str:
    """Why the sender check would not believe a hook the launcher starts now ("": it would)."""
    python = agent_hooks.launcher.python_now()
    argv = [python, "-I", "-S", sender.runner_path(), "claude-code", "pre_tool"]
    return sender.runner_problem(argv, python, sender.believed_interpreters())


def _said() -> list[str]:
    return [row["identifier"] for row in audit.read_findings(limit=50)]


@pytest.mark.parametrize("looks", [1, 3])
def test_a_hook_is_believed_at_once_when_the_python_is_back(engine, looks):
    engine.goes()
    for _look in range(looks):
        agent_hooks.keep_hooks()
    engine.comes_back()
    assert _believed() == ""                                      # before any look, and after one
    agent_hooks.keep_hooks()
    assert _believed() == ""
    assert _said() == [unchecked.FINDING_ID]                      # the gap, and no "the program changed" beside it


def test_a_python_swapped_during_the_gap_is_not_believed(engine):
    """The record is kept through the gap: a new reading would trust whatever came back in its place."""
    engine.goes()
    agent_hooks.keep_hooks()
    engine.base.write_text('#!/bin/sh\nexit 0\n', encoding="utf-8")
    engine.base.chmod(0o755)
    agent_hooks.keep_hooks()
    assert "no longer hashes as recorded" in _believed()
    assert hook_watch.INTERPRETER_CHANGED_ID in _said()


def test_an_environment_planted_beside_the_python_is_not_believed(engine):
    """An interpreter that is there and refused (``judge_python.resolved``) is not one that is gone."""
    (engine.base.parent.parent / judge_python.VENV_MARKER).write_text("home = /elsewhere\n", encoding="utf-8")
    agent_hooks.keep_hooks()
    assert runner_record.interpreters() == () and _believed()


@pytest.mark.parametrize("left", ["an older launcher", "one a gap left without its base interpreter"])
def test_the_next_look_brings_the_launcher_up_to_date(engine, left):
    launcher = agent_hooks.launcher.path()
    current = launcher.read_text(encoding="utf-8")
    if left == "an older launcher":
        launcher.write_text(f'#!/bin/sh\nfor py in {engine.base} $(ls -t /none 2>/dev/null); do\n    [ -x "$py" ] && exec "$py" -I -S "$@"\ndone\n'
                            "exit 0\n", encoding="utf-8")
    else:
        launcher.write_text(current.replace(f"{os.path.realpath(engine.base)} ", ""), encoding="utf-8")
        assert _believed()
    agent_hooks.keep_hooks()
    assert launcher.read_text(encoding="utf-8") == current and _believed() == ""


def test_a_look_writes_no_launcher_where_no_agent_uses_one(engine):
    agent_hooks.launcher.path().unlink()
    agent_hooks.keep_hooks()
    assert not agent_hooks.launcher.path().exists()


def test_the_notice_says_that_actions_were_not_checked(engine):
    """It read "did something Blackbox watches for … one of your own rules covers it" (as BB-188 for a removed hook)."""
    engine.goes()
    agent_hooks.keep_hooks()
    [row] = audit.read_findings(limit=5)
    notice = wording.finding(row)
    assert "not checked" in notice.title and "not checked" in notice.body
    assert "your own rules" not in notice.body and str(engine.base) not in notice.title + notice.body


def test_the_notice_of_a_removed_hook_says_so(engine, tmp_path):
    (tmp_path / "home" / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    agent_hooks.keep_hooks()
    [row] = audit.read_findings(limit=5)
    notice = wording.finding(row)
    assert "hook" in notice.title and "removed or changed" in notice.title and "your own rules" not in notice.body
