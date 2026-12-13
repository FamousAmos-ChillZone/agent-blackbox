"""Who sent a hook event is read from the kernel, not from the event (DEC-144; scorecard M-A7, gap G2.2).

``observe.sent_by_runner`` is what lets ``POST /api/agent-hooks/event`` record an event: the
process holding the connection must be the installed hook runner, its parent the process the
event names, and that agent's program among its parents. These tests run REAL processes over a
REAL loopback connection: a Python script named ``claude`` (Claude Code, as the observer
classifies it) starts a sender at the installed runner's path, which connects and says its pids.
The forged-sender contract on the route itself is ``test_blackbox_agent_hook_events_sender.py``.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys

import pytest

from plugins.blackbox.agent_hooks.observe import Sender, sent_by_runner
from plugins.blackbox.agent_hooks.protect.identity import identity

#: The sender: connects to the port it is given, says "<its pid> <its parent's pid>", then waits
#: for the test to close the connection (so the connection is open while it is checked).
SENDER = """import os, socket, sys
connection = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
connection.sendall(f"{os.getpid()} {os.getppid()}\\n".encode())
connection.recv(1)
"""
#: An agent none of these processes is. WHY not Claude Code here: the test process's own parents
#: can be a real agent (tests run inside Claude Code and Codex sessions), and a runner whose
#: parents include the agent the event names is, rightly, that agent's.
OTHER_AGENT = "cursor"
#: The "agent": runs the sender it is given and waits for it, as an agent waits for its hook.
AGENT = """import subprocess, sys
subprocess.run([sys.executable, *sys.argv[1:]], check=False)
"""


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox"))
    runner = tmp_path / "blackbox" / "agent-hooks" / "runner.py"
    runner.parent.mkdir(parents=True)
    runner.write_text(SENDER, encoding="utf-8")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "claude").write_text(AGENT, encoding="utf-8")
    return tmp_path


def _sent(*launch: str):
    """Start *launch* (with the listening port appended), accept its connection and return
    ``(Sender as the dashboard sees it, the sender's pid, its parent's pid, the connection, process)``."""
    server = socket.create_server(("127.0.0.1", 0))
    server.settimeout(20)
    process = subprocess.Popen([sys.executable, *launch, str(server.getsockname()[1])])
    connection, address = server.accept()
    connection.settimeout(20)
    runner_pid, parent_pid = (int(word) for word in connection.makefile().readline().split())
    sender = Sender(sender_port=address[1], dashboard_port=server.getsockname()[1])
    server.close()
    return sender, runner_pid, parent_pid, connection, process


def _done(connection, process) -> None:
    connection.close()
    process.wait(timeout=20)


def test_the_agents_own_runner_is_proven(home):
    sender, runner_pid, parent_pid, connection, process = _sent(str(home / "bin" / "claude"), str(home / "blackbox" / "agent-hooks" / "runner.py"))
    try:
        assert sent_by_runner(sender, runner_pid, parent_pid, "claude-code")
        assert not sent_by_runner(sender, runner_pid, parent_pid, OTHER_AGENT)   # not the agent the event names
    finally:
        _done(connection, process)


def test_a_program_that_is_not_the_installed_runner_is_not(home):
    elsewhere = home / "runner.py"
    elsewhere.write_text(SENDER, encoding="utf-8")
    sender, runner_pid, parent_pid, connection, process = _sent(str(home / "bin" / "claude"), str(elsewhere))
    try:
        assert not sent_by_runner(sender, runner_pid, parent_pid, "claude-code")
    finally:
        _done(connection, process)


def test_the_runner_started_by_a_program_that_is_not_the_agent_is_not(home):
    sender, runner_pid, parent_pid, connection, process = _sent(str(home / "blackbox" / "agent-hooks" / "runner.py"))
    try:
        assert not sent_by_runner(sender, runner_pid, parent_pid, OTHER_AGENT)
    finally:
        _done(connection, process)


def test_a_pid_that_does_not_hold_the_connection_is_not(home):
    sender, runner_pid, parent_pid, connection, process = _sent(str(home / "bin" / "claude"), str(home / "blackbox" / "agent-hooks" / "runner.py"))
    try:
        assert not sent_by_runner(Sender(sender.sender_port + 1, sender.dashboard_port), runner_pid, parent_pid, "claude-code")
        assert not sent_by_runner(sender, parent_pid, parent_pid, "claude-code")   # the agent itself holds no such connection
        assert not sent_by_runner(Sender(0, sender.dashboard_port), runner_pid, parent_pid, "claude-code")
    finally:
        _done(connection, process)


def test_the_runner_says_which_process_it_is():
    """The runner's identity carries its own pid, which the check above starts from."""
    body = identity("claude-code", {}, lambda payload, *keys: next((payload[key] for key in keys if key in payload), None))
    assert body["runner_pid"] == os.getpid() and body["pid"] == os.getppid()

