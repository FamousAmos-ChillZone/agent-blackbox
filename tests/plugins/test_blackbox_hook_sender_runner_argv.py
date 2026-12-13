"""A hook event is believed only from the real hook runner, not from any program that names its path.

Security finding (LOOP-002 cycle 51; re-check of the dashboard-token Critical M-A7's second half,
forged hook events, after its fix landed on land/engine-2026-12-12 @ e5e50d0cdb; map N2/N36).
The landed fix (``agent_hooks/observe/sender.py``) believes an event only when the process holding
the connection runs the installed hook runner, its parent is the pid the event names, and an
ancestor is the agent's real program. "Runs the runner" (``_runs_the_runner``) is any argument that
resolves to the runner's path. So ``python3 -c '<open a socket, post an event>'
~/.../agent-hooks/runner.py``, started from inside the agent's own tree (its shell tool), passes:
the forged program only has to NAME the runner, not run it. The fix's own doc accepts that a
process the agent starts counts as the agent. But then any program can forge any event (fake
clean verdicts, "sandboxed", a completed call that never ran) as long as it carries the runner path
as a spare argument.

Contract: a process whose command runs inline code (``-c``) or names the runner anywhere but as the
script it runs is not the runner; the runner started as ``<python> <runner.py> <event>`` is. Red on
e5e50d0cdb.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.agent_hooks.observe import sender


@pytest.fixture
def runner(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    path = tmp_path / "bb" / "agent-hooks" / "runner.py"
    path.parent.mkdir(parents=True)
    path.write_text("# the installed runner\n", encoding="utf-8")
    return str(path)


def test_the_runner_started_as_its_script_is_believed(runner):
    assert sender._runs_the_runner(["/usr/bin/python3", runner, "pre_tool_call"])


@pytest.mark.parametrize("argv", [
    ["/usr/bin/python3", "-c", "import socket  # posts its own event", "RUNNER"],
    ["/bin/sh", "-c", "exec python3 -c pass", "RUNNER"],
    ["/usr/bin/python3", "/tmp/forger.py", "RUNNER"],
], ids=["python -c with the runner as a spare argument", "shell -c", "another script naming the runner"])
def test_a_program_that_only_names_the_runner_is_not_believed(runner, argv):
    argv = [runner if word == "RUNNER" else word for word in argv]
    assert not sender._runs_the_runner(argv), f"{argv} names the runner without running it"


# -- the fix (LOOP-004 cycle 18): the runner is the script a Python interpreter runs ---------------


@pytest.mark.parametrize("argv", [
    ["/usr/bin/python3", "-I", "RUNNER", "claude-code", "pre_tool", "http://127.0.0.1:9700"],
    ["/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python", "RUNNER", "codex", "pre_tool"],
    ["/opt/homebrew/bin/python3.13", "-u", "-B", "RUNNER", "gemini-cli", "prompt"],
], ids=["isolated flag", "macOS framework Python", "plain flags"])
def test_the_runner_as_real_interpreters_start_it_is_believed(runner, argv):
    assert sender._runs_the_runner([runner if word == "RUNNER" else word for word in argv])


@pytest.mark.parametrize("argv", [
    ["/usr/bin/python3", "-m", "pdb", "RUNNER"],
    ["/usr/bin/python3", "-X", "importtime", "RUNNER"],
    ["/usr/bin/node", "RUNNER", "claude-code", "pre_tool"],
    ["/usr/bin/python3", "RUNNER.copy"],
], ids=["python -m", "an option that takes a value", "not a Python interpreter", "another file beside it"])
def test_anything_else_is_not_the_runner(runner, argv):
    assert not sender._runs_the_runner([runner if word == "RUNNER" else runner + ".copy" if word == "RUNNER.copy" else word for word in argv])
