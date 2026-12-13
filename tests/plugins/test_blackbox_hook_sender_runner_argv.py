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


PYTHON = "/usr/bin/python3"   # the kernel's record of a real interpreter (its basename is what is judged)


def test_the_runner_started_as_its_script_is_believed(runner):
    assert sender._runs_the_runner(["/usr/bin/python3", "-I", runner, "pre_tool_call"], PYTHON)


@pytest.mark.parametrize("argv", [
    ["/usr/bin/python3", "-c", "import socket  # posts its own event", "RUNNER"],
    ["/bin/sh", "-c", "exec python3 -c pass", "RUNNER"],
    ["/usr/bin/python3", "/tmp/forger.py", "RUNNER"],
], ids=["python -c with the runner as a spare argument", "shell -c", "another script naming the runner"])
def test_a_program_that_only_names_the_runner_is_not_believed(runner, argv):
    argv = [runner if word == "RUNNER" else word for word in argv]
    assert not sender._runs_the_runner(argv, PYTHON), f"{argv} names the runner without running it"


# -- the fix (LOOP-004 cycle 18): the runner is the script a Python interpreter runs ---------------


@pytest.mark.parametrize("argv", [
    ["/usr/bin/python3", "-I", "RUNNER", "claude-code", "pre_tool", "http://127.0.0.1:9700"],
    ["/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python", "-I", "RUNNER", "codex", "pre_tool"],
    ["/opt/homebrew/bin/python3.13", "-u", "-I", "-B", "RUNNER", "gemini-cli", "prompt"],
], ids=["isolated flag", "macOS framework Python", "plain flags"])
def test_the_runner_as_real_interpreters_start_it_is_believed(runner, argv):
    assert sender._runs_the_runner([runner if word == "RUNNER" else word for word in argv], argv[0])


@pytest.mark.parametrize("argv", [
    ["/usr/bin/python3", "-m", "pdb", "RUNNER"],
    ["/usr/bin/python3", "-X", "importtime", "RUNNER"],
    ["/usr/bin/node", "RUNNER", "claude-code", "pre_tool"],
    ["/usr/bin/python3", "RUNNER.copy"],
], ids=["python -m", "an option that takes a value", "not a Python interpreter", "another file beside it"])
def test_anything_else_is_not_the_runner(runner, argv):
    assert not sender._runs_the_runner([runner if word == "RUNNER" else runner + ".copy" if word == "RUNNER.copy" else word for word in argv], argv[0])



# -- review of b4959ab622: the kernel's executable, and -I mandatory --------------------------------


def test_argv_chosen_by_the_process_is_not_believed(runner):
    """``exec -a python3 /bin/cat <runner> -``: argv says Python; the kernel says /bin/cat."""
    assert not sender._runs_the_runner(["python3", "-I", runner, "-"], "/bin/cat")


def test_a_runner_started_without_isolation_is_not_believed(runner):
    """Without -I, PYTHONPATH or a sitecustomize runs any code under the runner's exact argv."""
    assert not sender._runs_the_runner(["/usr/bin/python3", runner, "claude-code", "pre_tool"], PYTHON)


def test_the_hook_launcher_starts_every_runner_isolated(tmp_path, monkeypatch):
    from plugins.blackbox import agent_hooks
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    launcher = agent_hooks._python().read_text(encoding="utf-8")
    assert 'exec "$py" -I "$@"' in launcher


def test_the_installed_runner_runs_isolated(tmp_path, monkeypatch):
    """The copied runner imports its siblings under -I (its folder is not on the path by itself then)."""
    import subprocess
    import sys
    from plugins.blackbox import agent_hooks
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    copied = agent_hooks._runner()
    done = subprocess.run([sys.executable, "-I", str(copied), "claude-code", "session_end", "http://127.0.0.1:9"],
                          input="{}", capture_output=True, text=True, timeout=60, check=False)
    assert "ModuleNotFoundError" not in done.stderr and "ImportError" not in done.stderr, done.stderr[-1500:]
