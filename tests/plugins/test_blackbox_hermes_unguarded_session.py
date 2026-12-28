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
    store.reset()
    yield root / "logs" / "errors.log", table
    store.reset()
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
    assert (row["pid"], row["agent"], row["status"]) == (PID, "hermes", "unprotected")
    assert [run["pid"] for run in tracking.live()["unprotected"] if run["agent"] == "hermes"] == [PID]
    assert "No module" not in row["reason"]           # the log's words, which any program can write, are not repeated
    assert len(audit.read_findings(limit=200)) == 1   # the list does not record the same session a second time
    table.clear()
    assert hermes_load.still_running() == []


@pytest.mark.parametrize("logged, started", [(300, None), (300, 200), (900, 903)],
                         ids=["ended", "started-after-the-line", "before-the-upgrade"])
def test_no_alarm_for_an_ended_process_or_a_line_from_before_the_upgrade(upgraded, logged, started):
    log, table = upgraded
    log.write_text(_line(logged), encoding="utf-8")
    if started is not None:
        _runs(table, started)
    assert hermes_load.catch_up() == 0 and _findings() == [] and hermes_load.still_running() == []
    assert not hermes_load.may_still_run()


def _seen(pid: int, ago: float) -> None:
    at = time.time() - ago
    store.put(model.Instance(key=f"hermes:{pid}", agent="hermes", kind="session", pid=pid, started=at, last=at))


def test_a_protected_session_is_never_named_nor_hinted_at(upgraded):
    """The control: an ordinary session opened just before another one failed to load and ended."""
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    _runs(table, 303)
    _seen(PID, 301)
    assert hermes_load.catch_up() == 0 and hermes_load.still_running() == [] and not hermes_load.may_still_run()


def test_a_line_that_fits_no_process_is_said_without_naming_one_until_none_is_left(upgraded):
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    _runs(table, 400)                                     # open since before the line, too long to be tied to it
    assert hermes_load.catch_up() == 1
    found, = _findings()
    assert "may still run without Blackbox" in found["title"] and str(PID) not in found["title"] + found["evidence"] + found["advice"]
    assert hermes_load.still_running() == [] and hermes_load.may_still_run()
    _runs(table, 100, pid=PID + 1)                        # a Hermes opened after that line does not keep it said
    del table[PID]
    assert not hermes_load.may_still_run()
    _runs(table, 400)
    _seen(PID, 5)                                         # nor does one Blackbox sees
    assert not hermes_load.may_still_run()


def test_a_gateway_idle_for_days_does_not_keep_the_message_for_ever(upgraded, monkeypatch):
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    _runs(table, 5 * 86400, command="/x/python3 -m hermes_cli.main gateway run")
    assert hermes_load.catch_up() == 1 and hermes_load.may_still_run()
    now = time.time()
    monkeypatch.setattr(hermes_load.time, "time", lambda: now + 23 * 3600)
    assert hermes_load.may_still_run()
    monkeypatch.setattr(hermes_load.time, "time", lambda: now + 24 * 3600)
    assert not hermes_load.may_still_run()
    assert hermes_load.catch_up() == 0 and len(_findings()) == 1      # said once, and kept there


def test_the_message_is_one_finding_and_no_line_can_keep_it_longer_than_its_day(upgraded, monkeypatch):
    """Anything can write to that log: lines dated years ahead, many of them, and an upgrade that never finished."""
    log, table = upgraded
    constants.blackbox_home().joinpath(*hermes_load.INSTALL_MANIFEST).unlink()
    log.write_text("", encoding="utf-8")
    assert hermes_load.catch_up() == 0                    # the first look is behind us: every new line is read
    _runs(table, 5 * 86400)
    with log.open("a", encoding="utf-8") as handle:
        handle.write(_line(300) + _line(299) + _line(-9 * 365 * 86400))
    assert hermes_load.catch_up() == 1 and hermes_load.may_still_run()
    now = time.time()
    monkeypatch.setattr(hermes_load.time, "time", lambda: now + 24 * 3600 + 5)
    assert not hermes_load.may_still_run()
    with log.open("a", encoding="utf-8") as handle:
        handle.write(_line(-24 * 3600))                   # a load that failed a day later is not the upgrade's
    assert hermes_load.catch_up() == 1 and not hermes_load.may_still_run()
    assert "started without Blackbox" in _findings()[0]["title"] or "started without Blackbox" in _findings()[-1]["title"]


def test_the_live_rounds_three_lines_name_the_session_and_nothing_else(upgraded):
    """macOS round: the session's line 4 s after its start, then two of commands that had ended by the look."""
    log, table = upgraded
    log.write_text(_line(300) + _line(164) + _line(164), encoding="utf-8")
    _runs(table, 304)
    assert hermes_load.catch_up() == 1
    assert [row["pid"] for row in hermes_load.still_running()] == [PID] and not hermes_load.may_still_run()


def test_many_lines_cost_one_pass_over_the_processes(upgraded, monkeypatch):
    log, table = upgraded
    log.write_text("".join(_line(300) for _ in range(1000)), encoding="utf-8")
    _runs(table, 303)
    passes, real = [], hermes_process.sessions
    monkeypatch.setattr(hermes_process, "sessions", lambda found: passes.append(1) or real(found))
    assert hermes_load.catch_up() == 1 and len(passes) == 1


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
    line, = health.render_lines(health.operator_health(health.HealthInputs(**facts, hermes_may_be_unguarded=True)))
    assert "a Hermes started during the upgrade may still run without Blackbox" in line and "close it and start it again" in line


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
