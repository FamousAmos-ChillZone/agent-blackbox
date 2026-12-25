"""A copy of an agent Blackbox can not place (Claude Code inside VS Code runs the extension's own program) is treated as
OUTSIDE the sandbox: refused in Block, always recorded, never "connected" (BB-057, DEC-427; live round on a real Mac).

Its events were judged and then thrown away as a forger's: its hook runner is Blackbox's, its parent is Claude Code, but the
program is not the install Blackbox recorded. It is still never TRUSTED as that agent (LES-PENDING-40aed5): it has a session
of its own, may not say it is sandboxed, and does not count as the agent's proven activity (DEC-144). A sender that is not
the runner at all still leaves nothing (``test_blackbox_agent_hook_events_sender.py``).

Real processes over a real loopback connection, as in ``test_blackbox_agent_hook_sender_check.py``: a script at the
extension's real path starts the installed runner's stand-in, which holds the connection.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
from collections import OrderedDict
from pathlib import Path

import pytest

from plugins.blackbox import agent_hooks, audit
from plugins.blackbox.agent_hooks.observe import Sender, sent_by_runner, session_start
from plugins.blackbox.agent_hooks.protect import events
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.notify import wording
from plugins.blackbox.shields.files import changes, sandbox
from plugins.blackbox.shields.files.sandbox import session_check

SENDER = """import os, socket, sys
connection = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
connection.sendall(f"{os.getpid()} {os.getppid()}\\n".encode())
connection.recv(1)
"""
AGENT = """import os, subprocess, sys
subprocess.run([os.path.realpath(sys.executable), "-I", "-S", *sys.argv[1:]], check=False)
"""
#: Where each copy lies, relative to the home (the extension's: read from a Mac with it installed, 2026-12-25).
EXTENSION = ".vscode/extensions/anthropic.claude-code-2.1.358-darwin-arm64/resources/native-binary/claude"
INSTALLED = ".local/share/claude/versions/2.1.358/claude"


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    (home / ".claude").mkdir()
    runner = home / "bb" / "agent-hooks" / "runner.py"
    runner.parent.mkdir(parents=True)
    runner.write_text(SENDER, encoding="utf-8")
    base = os.path.realpath(sys.executable)
    runner.with_name("judge-here.json").write_text(json.dumps({"interpreters": [base], "interpreter_hashes": {
        base: hashlib.sha256(Path(base).read_bytes()).hexdigest()}}), encoding="utf-8")
    for place in (EXTENSION, INSTALLED):
        (home / place).parent.mkdir(parents=True)
        (home / place).write_text(AGENT, encoding="utf-8")
    monkeypatch.setattr(sandbox.platform, "unavailable", lambda: None)
    monkeypatch.setattr(session_start, "_refusal", session_check.refusal)   # as api_routes.register wires it
    monkeypatch.setattr(session_start, "_listeners", [])
    monkeypatch.setattr(events, "_answered", OrderedDict())   # no other test's answer for the same call
    changes.reset()
    session_check.reset()
    yield home
    session_check.reset()
    changes.reset()


@pytest.fixture
def mode(monkeypatch):
    state = {"mode": "block", "shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    return state


@pytest.fixture
def send(home):
    """``send(place, **event)``: one hook event from the copy at *place*, answered as the dashboard answers it."""
    def one(place: str, **event) -> dict:
        server = socket.create_server(("127.0.0.1", 0))
        server.settimeout(20)
        port = server.getsockname()[1]
        process = subprocess.Popen([sys.executable, str(home / place), str(home / "bb" / "agent-hooks" / "runner.py"), str(port)])
        connection, address = server.accept()
        connection.settimeout(20)
        try:
            runner_pid, parent = (int(word) for word in connection.makefile().readline().split())
            sender = Sender(address[1], port)
            assert sent_by_runner(sender, runner_pid, parent, "claude-code") is (place == INSTALLED)   # never trusted as the agent
            body = {"agent": "claude-code", "event": "pre_tool", "session": "s-1", "cwd": str(home), "tool_name": "terminal",
                    "args": {"command": "ls"}, "tool_call_id": "t-1", "pid": parent, "runner_pid": runner_pid, **event}
            answer = events.answer_event(body, sender)
            assert agent_hooks.settle(10.0)
            return answer
        finally:
            connection.close()
            process.wait(timeout=20)
            server.close()
    return one


def _row():
    return next(row for row in agent_hooks.rows() if row.id == "claude-code")


def test_in_block_the_extensions_copy_is_refused_recorded_and_said_in_the_existing_words(send, mode):
    answer = send(EXTENSION)
    assert answer["decision"] == "block" and "new terminal window" in answer["message"] and answer["recorded"] is True
    [row] = audit.read_findings(limit=5)
    assert row["identifier"].endswith(session_check.FINDING) and row["decision"] == "block"
    notice = wording.finding(row)
    assert notice.title == "Blackbox stopped Claude Code" and "sandbox" in notice.body, notice.body


def test_in_audit_it_goes_on_and_is_recorded(send, mode):
    mode["mode"] = "audit"
    answer = send(EXTENSION)
    assert answer["decision"] == "allow" and answer["recorded"] is True
    [recorded] = [row for row in audit.read_audit(limit=20) if row.get("event") == "pre_tool_call"]
    assert recorded["detail"]["unplaced_copy"] is True


def test_an_agent_the_person_does_not_sandbox_is_recorded_never_refused(send, mode):
    mode["shields"]["file-shield"]["sandboxed"] = []
    answer = send(EXTENSION)
    assert answer["decision"] == "allow" and answer["recorded"] is True


def test_status_never_says_connected_for_it(send, mode):
    mode["mode"] = "audit"
    send(INSTALLED)
    proven = _row().events
    send(EXTENSION, tool_call_id="t-2")
    assert _row().events == proven, "it is not the agent's own proven activity"
    record = events.read_state()["agents"]["claude-code"]
    state, detail = agent_hooks._state_of(agent_hooks.BY_ID["claude-code"], True, True, record)
    assert state == "degraded" and "new terminal window" in detail and "Claude Code" in detail


def test_its_word_that_it_is_sandboxed_is_not_taken_and_the_real_session_is_untouched(send, mode):
    assert send(INSTALLED)["decision"] == "allow"
    assert send(EXTENSION, sandboxed=True, tool_call_id="t-2")["decision"] == "block"
    assert send(INSTALLED, tool_call_id="t-3")["decision"] == "allow", "a copy naming the same session must not refuse the real one"
    sessions = events.read_state()["agents"]["claude-code"]["sessions"]
    assert len(sessions) == 2 and not any(row["sandboxed"] for row in sessions.values())
