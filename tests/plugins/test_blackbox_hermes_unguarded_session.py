"""A Hermes session that lost Blackbox during an upgrade is named, everywhere, until it is closed.

Live round, macOS, 1.5.0 to 1.10.0 (2026-12-28): a Hermes started while the old dashboard was still copying the plugin
could not load it and read a protected file 15 of 15 times, while ``blackbox status`` said "ok, nothing to do". Three
causes, each red on the base: the first look at Hermes's log skipped what was logged before the END of the upgrade, the
list of processes without Blackbox knows the coding agents only, and health never heard of such a session.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from _blackbox_loader import load_blackbox

audit = load_blackbox("audit")
constants = load_blackbox("kernel.constants")
health = load_blackbox("kernel.health")
hermes_load = load_blackbox("agent_hooks.hermes_load")
hermes_process = load_blackbox("agent_hooks.observe.hermes_process")
observe = load_blackbox("agent_hooks.observe")
store = load_blackbox("agent_hooks.instances.store")
model = load_blackbox("agent_hooks.instances.model")
tracking = load_blackbox("agent_hooks.tracking")

REPO = Path(__file__).resolve().parents[2]
CHAT = "/opt/h/venv/bin/python3 /opt/h/venv/bin/hermes chat -q hello"
PID = 4242


def _line(seconds_ago: float) -> str:
    at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - seconds_ago))
    return f"{at},123 WARNING hermes_cli.plugins: Failed to load plugin 'blackbox': No module named 'hermes_plugins.blackbox.guard'\n"


def _set_age(path: Path, seconds_ago: float) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.utime(path, (time.time() - seconds_ago, time.time() - seconds_ago))


@pytest.fixture
def upgraded(monkeypatch, tmp_path):
    """An upgrade that began 600 s ago and finished 60 s ago; ``table`` is the machine's process list."""
    root = tmp_path / "hermes-root"
    (root / "logs").mkdir(parents=True)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    _set_age(constants.blackbox_home() / hermes_load.UPGRADE_BEGAN, 600)
    _set_age(constants.blackbox_home().joinpath(*hermes_load.INSTALL_MANIFEST), 60)
    table: dict[int, object] = {}
    monkeypatch.setattr(observe, "read_table", lambda: dict(table))
    hermes_load._reported.clear()
    yield root / "logs" / "errors.log", table
    hermes_load._reported.clear()


def _runs(table: dict, started_ago: float, pid: int = PID, command: str = CHAT) -> None:
    table[pid] = observe.Proc(pid, 1, time.time() - started_ago, command)


def _findings() -> list[dict]:
    return [row for row in audit.read_findings(limit=200) if str(row.get("tool_call_id")).startswith("hermes-load:")]


def test_a_session_that_lost_blackbox_during_the_upgrade_is_told_and_listed_until_it_is_closed(upgraded):
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    _runs(table, 303)
    assert hermes_load.catch_up() == 1 and len(_findings()) == 1
    row, = hermes_load.still_running()
    assert (row["pid"], row["agent"], row["status"]) == (PID, "hermes", "unprotected") and "guard" in row["reason"]
    assert [run["pid"] for run in tracking.live()["unprotected"] if run["agent"] == "hermes"] == [PID]
    assert len(audit.read_findings(limit=200)) == 1   # the list does not record the same session a second time
    table.clear()
    assert hermes_load.still_running() == []


@pytest.mark.parametrize("logged, started", [(300, None), (300, 5000), (300, 200), (900, 903)],
                         ids=["ended", "started-long-before", "started-after-the-line", "before-the-upgrade"])
def test_no_alarm_for_an_ended_process_or_a_line_from_before_the_upgrade(upgraded, logged, started):
    log, table = upgraded
    log.write_text(_line(logged), encoding="utf-8")
    if started is not None:
        _runs(table, started)
    assert hermes_load.catch_up() == 0 and _findings() == [] and hermes_load.still_running() == []


def test_a_look_while_the_upgrade_is_still_running_counts_from_its_start_too(upgraded):
    """The new dashboard starts before the installer is done: the install record still carries the LAST install's time."""
    log, table = upgraded
    _set_age(constants.blackbox_home().joinpath(*hermes_load.INSTALL_MANIFEST), 86400)
    log.write_text(_line(7200) + _line(300), encoding="utf-8")
    _runs(table, 303)
    assert hermes_load.catch_up() == 1
    assert "times since" not in _findings()[0]["evidence"]


def test_a_reused_pid_or_a_session_blackbox_sees_is_not_called_unprotected(upgraded):
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    _runs(table, 303)
    assert hermes_load.catch_up() == 1
    _runs(table, 10)                                      # the same number, another process
    assert hermes_load.still_running() == []
    _runs(table, 303)
    now = time.time()
    store.put(model.Instance(key="hermes:s1", agent="hermes", kind="session", pid=PID, started=now, last=now))
    assert hermes_load.still_running() == []


def test_many_lines_cost_one_pass_over_the_processes(upgraded, monkeypatch):
    """An agent can write to Hermes's log: 4,500 such lines held up the look that also puts removed hooks back."""
    log, table = upgraded
    log.write_text("".join(_line(300) for _ in range(1000)), encoding="utf-8")
    _runs(table, 303)
    passes, real = [], hermes_process.sessions
    monkeypatch.setattr(hermes_process, "sessions", lambda found: passes.append(1) or real(found))
    assert hermes_load.catch_up() == 1 and len(passes) == 1


@pytest.mark.parametrize("command, is_session", [
    (CHAT, True), ("/x/python3.13 -m hermes_cli.main -p work chat", True), ("/x/python3 -m tui_gateway.entry", True),
    ("/x/python3 /x/bin/hermes chat -q blackbox", True),
    ("/x/python3 /x/bin/hermes blackbox dashboard", False), ("/x/python3 -m hermes_cli.main -p work blackbox sync", False),
    ("vim hermes", False), ("/x/python3 -c hermes", False)])
def test_which_processes_are_hermes_sessions(command, is_session):
    proc = observe.Proc(PID, 1, time.time(), command)
    assert bool(hermes_process.sessions({PID: proc})) is is_session


def test_health_names_the_session_and_is_never_ok_while_it_runs():
    facts = dict(node_reachable=True, ruleset_age_s=1.0, sync_interval_s=900.0, rule_count=5)
    assert "nothing to do" in health.render_lines(health.operator_health(health.HealthInputs(**facts)))[0]
    line, = health.render_lines(health.operator_health(health.HealthInputs(**facts, hermes_unguarded=(PID,))))
    assert "[SECURITY]" in line and str(PID) in line and "start it again" in line and "nothing to do" not in line


def _bash(text: str, name: str) -> str:
    return re.search(rf"^{name}\(\)\s*\{{.*?^\}}\n", text, re.MULTILINE | re.DOTALL).group(0)


@pytest.mark.parametrize("was_here", [True, False])
def test_the_installer_marks_the_start_of_an_upgrade_and_its_last_lines_name_hermes(tmp_path, was_here):
    text = (REPO / "scripts" / "blackbox-install.sh").read_text(encoding="utf-8")
    home = tmp_path / "blackbox"
    home.mkdir()
    made = "" if was_here else f"{home}\n"
    script = "\n".join([f'BLACKBOX_HOME="{home}"', f'INSTALL_LOCK_MADE_FOLDERS="{made}"', "BLACKBOX_UPGRADE=false",
                        *(_bash(text, name) for name in ("install_path_exists", "install_existed_before", "note_upgrade_began",
                                                         "restart_agents_notice")),
                        "note_upgrade_began", "restart_agents_notice"])
    said = subprocess.run(["/bin/bash", "-euc", script], capture_output=True, text=True, timeout=60, check=True).stdout
    assert (home / hermes_load.UPGRADE_BEGAN).exists() is was_here
    assert ("Hermes" in said and "start" in said) is was_here
    assert "note_upgrade_began" in _bash(text, "install_record_begin") and "restart_agents_notice" in _bash(text, "next_steps")


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="PowerShell (pwsh) is not installed")
@pytest.mark.parametrize("was_here", [True, False])
def test_the_windows_installer_does_the_same(tmp_path, was_here):
    text = (REPO / "scripts" / "blackbox-install.ps1").read_text(encoding="utf-8")
    parts = [re.search(rf"^function {name} \{{.*?^\}}\n", text, re.MULTILINE | re.DOTALL).group(0)
             for name in ("Set-UpgradeBegan", "Show-RestartAgents")]
    file = tmp_path / "t.ps1"
    file.write_text("\n".join([f"$BlackboxHome = '{tmp_path}'", f"function Test-WasHere($Path) {{ ${was_here} }}", *parts,
                               "Set-UpgradeBegan", "Show-RestartAgents"]), encoding="utf-8")
    said = subprocess.run(["pwsh", "-NoProfile", "-File", str(file)], capture_output=True, text=True, timeout=60, check=True).stdout
    assert (tmp_path / hermes_load.UPGRADE_BEGAN).exists() is was_here and ("Hermes" in said) is was_here
