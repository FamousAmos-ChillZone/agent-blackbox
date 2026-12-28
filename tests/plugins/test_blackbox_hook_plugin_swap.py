"""A coding agent's hook never lets a call pass because an upgrade swapped the plugin while the hook was loading it
(``agent_hooks.protect.judge_apart``, ``agent_hooks.protect.asked.verdict_here``).

2026-12-27, a real upgrade on Linux in Block mode: of 1,816 calls on a protected folder one ran. The dashboard had not
answered, the hook's own process was loading the plugin (one to two seconds), and the installer renamed the new folder into
place: half the modules came from the old version, half from the new, the import failed, and the hook took that for a broken
Blackbox and failed open. A plugin is broken only when a second, fresh process can not use it either, and a call that passes
unchecked always says so.

The installed runner's own files run here, each in a process of its own, on a stand-in plugin that is really swapped.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks.protect import judge_apart, judge_here, runner, spool
from tests.waiting import wait_until

DOWN = "http://127.0.0.1:9"   # nothing listens on the discard port
CALL = {"session_id": "s", "cwd": "/tmp", "tool_name": "Bash", "tool_input": {"command": "cat plan.txt"}}
UNCHECKED = b"this was not checked"

#: Every version leaves a line per load; REFUSES is a whole plugin, as both of the runner's judgements ask it.
LOADED = '''
import contextlib, os, threading, types
from pathlib import Path
with open(os.environ["LOADS"], "a", encoding="utf-8") as loads:
    loads.write("load\\n")
def swapped():
    """Tell the test this load is under way, and go on once the folder holds the new version."""
    Path(os.environ["LOADING"]).touch()
    while not Path(__file__).with_name("new_version").exists():
        threading.Event().wait(0.01)
'''
REFUSES = LOADED + '''
one_entry_read = one_snapshot = contextlib.nullcontext
action_context = types.SimpleNamespace(judging_here=contextlib.nullcontext)
guard = types.SimpleNamespace(PLAIN_CALL=("terminal", {}), refused_unjudged=lambda *a: None,
                              caller_verdict=lambda *a, **k: {"decision": "block", "message": "refused by the new version"})
def judge(body):
    return {"decision": "block", "message": "refused by the new version"}, None
'''
#: The old version, whose import (or whose judgement, when it is loaded) reaches a module the new version no longer has.
SWAPPED = {"while loading": LOADED + "swapped()\nfrom . import only_in_the_old_version\n",
           "while judging": REFUSES + '''
def judge(body, *a, **k):
    swapped()
    from . import only_in_the_old_version
guard.caller_verdict = judge
''',
           # Each check is isolated: one whose late import fails is skipped, and the rest answer "allow".
           "while judging, a check skipped": REFUSES + '''
def judge(body, *a, **k):
    swapped()
    answer = {"decision": "allow", "message": ""}
    return answer if a or k else (answer, None)
guard.caller_verdict = judge
'''}
BROKEN = {"it does not load": LOADED + "raise ImportError('broken install')\n",
          "it judges nothing": REFUSES + "def judge(body, *a, **k):\n    raise RuntimeError('broken install')\nguard.caller_verdict = judge\n"}
#: Fails the first time; the second load never ends.
THEN_HANGS = LOADED + '''
if len(Path(os.environ["LOADS"]).read_text(encoding="utf-8").split()) == 1:
    raise ImportError("half old, half new")
threading.Event().wait(60)
'''


def _version(folder: Path, events: str, *more: str) -> Path:
    protect = folder / "agent_hooks" / "protect"
    protect.mkdir(parents=True)
    for file in (folder / "agent_hooks" / "__init__.py", protect / "__init__.py", *(protect / name for name in more)):
        file.write_text("", encoding="utf-8")
    (protect / "events.py").write_text(events, encoding="utf-8")
    return folder


class Machine:
    """The runner as Blackbox installs it, naming a stand-in plugin in this test's folder."""

    def __init__(self, folder: Path) -> None:
        self.folder, self.plugin, self.loads = folder, folder / "blackbox", folder / "loads"

    def installed(self, events: str) -> None:
        _version(self.plugin, events, "only_in_the_old_version.py")
        self.runner = Path(agent_hooks.install_runner()).parent
        (self.runner / judge_here.JUDGE_HERE_FILE).write_text(json.dumps(
            {"plugin": str(self.plugin), judge_here.SPOOL_KEY: str(spool.folder()), "blackbox_home": os.environ["BLACKBOX_HOME"]}), encoding="utf-8")

    def ask(self, file: str, *arguments: str, swap: bool = False) -> tuple[int, bytes, bytes]:
        """Runs the runner's *file* on the call; with *swap*, the installer's two renames while the old version is in use."""
        new = _version(self.folder / "new", REFUSES, "new_version") if swap else None
        call = CALL if file == "runner.py" else {"tool_name": "exec", "args": {"command": "cat plan.txt"}}
        started = subprocess.Popen([sys.executable, "-I", "-S", str(self.runner / file), *arguments], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env={**os.environ, "LOADS": str(self.loads), "LOADING": str(self.folder / "loading")})
        started.stdin.write(json.dumps(call).encode())
        started.stdin.close()
        if new:
            wait_until((self.folder / "loading").exists, timeout=30, what="the old version in use")
            self.plugin.rename(self.folder / "old")
            new.rename(self.plugin)
        out, err = started.stdout.read(), started.stderr.read()
        return started.wait(60), out, err

    def hook(self, *, swap: bool = False) -> tuple[int, bytes, bytes]:
        return self.ask("runner.py", "claude-code", "pre_tool", DOWN, swap=swap)

    def verdict(self, *, swap: bool = False) -> bytes:
        return self.ask("verdict_here.py", str(time.time() + 20), "openclaw", swap=swap)[1]

    def loaded(self) -> int:
        return len(self.loads.read_text(encoding="utf-8").split())


@pytest.fixture
def machine(tmp_path, monkeypatch):
    for name, value in (("HOME", tmp_path), ("BLACKBOX_HOME", tmp_path / "bb"), ("HERMES_HOME", tmp_path / "hermes")):
        monkeypatch.setenv(name, str(value))
    return Machine(tmp_path)


pytestmark = pytest.mark.skipif(os.name != "posix", reason="the runner judges in a process of its own on POSIX only")


@pytest.mark.parametrize("when", SWAPPED)
def test_a_call_judged_while_an_upgrade_swaps_the_plugin_is_judged_by_the_new_one(machine, when):
    machine.installed(SWAPPED[when])
    code, out, err = machine.hook(swap=True)
    assert b"refused by the new version" in out + err and (code == 2 or b"deny" in out), (code, out, err)
    assert UNCHECKED not in err and machine.loaded() == 2


@pytest.mark.parametrize("how", BROKEN)
def test_a_plugin_broken_twice_lets_the_agent_work_and_says_the_call_was_not_checked(machine, how):
    machine.installed(BROKEN[how])
    code, out, err = machine.hook()
    assert (code, out) == (0, b"") and UNCHECKED in err, (code, out, err)
    assert machine.loaded() == 2   # never a third: the agent is waiting


def test_a_second_load_that_does_not_end_in_time_refuses_the_call(machine):
    machine.installed(THEN_HANGS)
    code, out, err = machine.hook()
    assert (code == 2 or b"deny" in out) and UNCHECKED not in err, (code, out, err)


@pytest.mark.parametrize("when", SWAPPED)
def test_a_runtime_that_asks_gets_the_new_versions_verdict_too(machine, when):
    machine.installed(SWAPPED[when])
    ready, answer = machine.verdict(swap=True).splitlines()
    assert ready == b"ready" and json.loads(answer)["verdict"]["message"] == "refused by the new version"


def test_a_runtime_that_asks_is_told_of_a_plugin_broken_twice(machine):
    machine.installed(BROKEN["it does not load"])
    assert machine.verdict() == b"broken\n" and machine.loaded() == 2


def test_a_runtime_that_asks_is_told_of_a_plugin_that_judges_nothing_twice(machine):
    machine.installed(BROKEN["it judges nothing"])
    ready, answer = machine.verdict().splitlines()
    assert ready == b"ready" and json.loads(answer) == {"broken": "RuntimeError"} and machine.loaded() == 2


@pytest.mark.parametrize("judged", [lambda body: ({}, None), lambda body: 1 / 0], ids=["no plugin", "it raises"])
def test_where_no_process_can_be_had_an_unchecked_call_says_so_too(monkeypatch, capsys, judged):
    monkeypatch.setattr(judge_here, "judge_here", judged)
    verdict = judge_apart.judge_on_a_thread("pre_tool", {}, time.time() + 20)
    assert not verdict.answer and UNCHECKED.decode() in capsys.readouterr().err


def test_a_tool_output_the_hook_can_not_read_passes_and_says_so(machine, monkeypatch, capsys):
    monkeypatch.setattr(runner.sys, "stdin", io.TextIOWrapper(io.BytesIO(b"[]")))
    assert runner.main(["runner.py", "claude-code", "post_tool", DOWN]) == 0
    assert UNCHECKED.decode() in capsys.readouterr().err
