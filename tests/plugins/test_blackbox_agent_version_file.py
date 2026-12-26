"""Claude Code started by its version file is Claude Code (BB-368).

Its installer puts each version at ``~/.local/share/claude/versions/<number>`` and links ``~/.local/bin/claude`` to it. Where that
is a plain file, no part of its real path is named ``claude``: started by it, no process was recognised as the agent, so its
hook events were dropped (no history, no notice) and Block mode never judged a session outside the sandbox.

Contracts: that file is the agent, in that place only; the events of a run started by it are believed, and another
program under that name is not; the helpers it starts from the same file and leaves idle are no unseen sessions.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.agent_hooks import observe, unguarded
from plugins.blackbox.agent_hooks.observe import sender as sender_module


@pytest.fixture
def version_file(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    file = home / ".local" / "share" / "claude" / "versions" / "2.1.358"
    file.parent.mkdir(parents=True)
    file.write_text("#!/bin/sh\n", encoding="utf-8")
    return file


def test_the_version_file_is_the_agent_and_nothing_near_it(version_file, tmp_path):
    assert observe.classify(f"{version_file} -p hi").id == "claude-code"
    link = tmp_path / "current"
    link.symlink_to(version_file)
    assert observe.classify(str(link)).id == "claude-code"
    inside = version_file.parent / "2.1.359" / "rg"   # a tool of a version kept as a folder
    for other in (inside, version_file.parents[1] / "2.1.358", tmp_path / "versions" / "2.1.358", tmp_path / "claude-versions" / "2.1.358"):
        assert observe.classify(str(other)) is None, other


@pytest.mark.parametrize("program, believed", [("version file", True), ("/bin/bash", False)])
def test_its_hook_events_are_believed_and_another_program_under_its_name_is_not(version_file, monkeypatch, program, believed):
    executable = str(version_file) if program == "version file" else program
    chain = [(30, 20, 0.0, "python3 -I -S runner.py", "/py"), (20, 10, 0.0, f"{version_file} -p hi", executable), (10, 1, 0.0, "-zsh", "/bin/zsh")]
    monkeypatch.setattr(observe, "checked_chain", lambda *a, **k: (chain, ""))
    assert observe.sent_by_runner(sender_module.Sender(1, 2), 30, 20, "claude-code") is believed


@pytest.mark.parametrize("words, launch, reported", [
    ("-p hi", "headless", True), ("", "interactive", True), ("--chrome-native-host", "background", False), ("--bg-spare", "background", False),
    ("--bg-pty-host x", "background", False), ("--daemon-worker", "background", False)])
def test_its_idle_helpers_are_not_reported_as_unseen_sessions(version_file, words, launch, reported):
    table = {20: observe.Proc(20, 1, 0.0, f"{version_file} {words}".strip())}
    [run] = observe.running(table)
    assert (run.agent, run.launch) == ("claude-code", launch)
    assert unguarded._reportable({"launch": run.launch, "reason": run.hooks_skipped}) is reported


def test_a_helpers_word_hides_no_run_whose_hooks_are_off(version_file):
    [run] = observe.running({20: observe.Proc(20, 1, 0.0, f"{version_file} --bg-spare --bare")})
    assert unguarded._reportable({"launch": run.launch, "reason": run.hooks_skipped})
