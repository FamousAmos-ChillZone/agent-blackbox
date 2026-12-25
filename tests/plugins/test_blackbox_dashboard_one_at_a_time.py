"""One dashboard per Blackbox home (BB-222; plugins/blackbox/dashboard/command.py).

``blackbox dashboard --port 9701`` beside the one on 9700 wrote its own pid, port and keys over the running engine's
records (``agent-hooks/dashboard.json``, ``engine.json``), so agents and programs lost the engine as soon as it ended.

* A second dashboard does not start while a recorded one runs on another port, and says where that one is.
* A dashboard that ended, or a pid another program has now, holds nobody back; nor does the same port (a restart).
* Two started at the same moment: the later one leaves the record alone and ends.

The live dashboard is a real process this test starts, recorded with the start time the real writer records.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

from plugins.blackbox.dashboard import command
from plugins.blackbox.kernel import constants
from tests.waiting import wait_until


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox"))
    return constants.blackbox_home()


@pytest.fixture
def running(home):
    """``running(port, words…)``: a process recorded as the dashboard on *port*; its command line holds *words*."""
    children = []

    def start(port: int, *words: str) -> subprocess.Popen:
        child = subprocess.Popen([sys.executable, "-c", "print('up', flush=True); import time; time.sleep(120)", *words],
                                 stdout=subprocess.PIPE, text=True)
        children.append(child)
        child.stdout.readline()
        path = home / "agent-hooks" / command.DASHBOARD_RECORD_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"pid": child.pid, "port": port, "start": command.started_at(child.pid)}), encoding="utf-8")
        return child

    yield start
    for child in children:
        child.kill()
        child.wait(timeout=10)


@pytest.fixture
def start(monkeypatch):
    """``start(port)`` runs the command up to the server: ``(exit code, the ports it would have served)``."""
    from plugins.blackbox.dashboard import platform, server
    served: list[int] = []
    monkeypatch.setattr(platform, "start_through_service", lambda port: "not-handed")
    monkeypatch.setattr(server, "start_dashboard", lambda port, prepare=None: served.append(port))
    monkeypatch.setattr(command, "_replace_existing_dashboard", lambda port: True)
    monkeypatch.setattr(command.attach, "attach_all", lambda **_: {})
    monkeypatch.setattr(command.process_guard, "make_private", lambda: command.process_guard.PRIVATE)
    return lambda port: (command.cmd_dashboard(SimpleNamespace(port=port)), served)


def test_a_second_dashboard_does_not_start_beside_a_running_one(running, start, home, capsys):
    child = running(9700, "blackbox", "dashboard")
    before = (home / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_bytes()
    assert start(9701) == (1, [])
    said = capsys.readouterr().out
    assert "http://127.0.0.1:9700" in said and str(child.pid) in said and "9701" in said
    assert (home / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_bytes() == before and child.poll() is None


def test_the_same_port_is_a_restart(running, start):
    running(9700, "blackbox", "dashboard")
    assert start(9700) == (0, [9700])


def test_a_dashboard_that_ended_holds_nobody_back(running, start):
    child = running(9700, "blackbox", "dashboard")
    child.kill()
    child.wait(timeout=10)
    assert start(9701) == (0, [9701])


def test_a_pid_another_program_has_now_holds_nobody_back(running, start, home):
    child = running(9700, "some", "program")
    path = home / "agent-hooks" / command.DASHBOARD_RECORD_FILE
    path.write_text(json.dumps({"pid": child.pid, "port": 9700, "start": 12345}), encoding="utf-8")
    assert start(9701) == (0, [9701])


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"pid": "x", "port": 9700}', '{"pid": 0, "port": 9700}', '{"pid": 1, "port": "9700"}'])
def test_a_record_that_names_no_process_holds_nobody_back(home, start, text):
    path = home / "agent-hooks" / command.DASHBOARD_RECORD_FILE
    path.parent.mkdir(parents=True)
    path.write_text(text, encoding="utf-8")
    assert start(9701) == (0, [9701])


def test_the_record_a_real_start_writes_is_recognised_on_this_os(home):
    """The writer's start time and the reader's are read the same way, on macOS too."""
    command.record_dashboard(9700)
    row = json.loads((home / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_text(encoding="utf-8"))
    assert row["start"] is not None and row["start"] == command.started_at(row["pid"])


def test_of_two_started_at_once_the_later_leaves_the_record_and_ends(running, home, monkeypatch):
    running(9700, "blackbox", "dashboard")
    before = (home / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_bytes()
    published = []
    from plugins.blackbox.dashboard import v1_routes
    monkeypatch.setattr(v1_routes, "publish", lambda app, port: published.append(port))
    server = SimpleNamespace(started=True, should_exit=False, servers=[], config=SimpleNamespace(port=9701, app=None))
    command.record_when_serving(server)
    wait_until(lambda: server.should_exit, what="the later dashboard ends")
    for thread in [each for each in threading.enumerate() if each.name == "blackbox-dashboard-record"]:
        thread.join(5)
    assert published == [] and (home / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_bytes() == before
