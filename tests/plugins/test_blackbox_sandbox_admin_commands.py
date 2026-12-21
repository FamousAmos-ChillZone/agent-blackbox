"""The ``sudo`` go-between: one command an agent wants to run as an administrator, asked in the system's own password
dialog with the exact command shown, run once outside the sandbox, nothing cached (DEC-257, part 4 of the 1.9.1
everyday sandbox; brokered/admin.py).

* ``admin-commands`` blocked: refused, nothing shown; asked (the default): the system dialog shows the WHOLE command,
  and the person's password is the only allow — Blackbox never answers it, so there is no "allow for good";
* each request is its own dialog and its own run (no password or grant is kept between two);
* only ``sudo <command>`` is served: sudo's own options (another user, a shell, the environment), control or hidden
  characters, and a command too long to show whole are refused before anything is shown;
* a machine whose platform cannot run a command as an administrator yet answers so, explicitly (LES-160);
* the audit row names the program and the exit code, never the command line.
"""

from __future__ import annotations

import dataclasses

import pytest

from plugins.blackbox import audit
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import api
from plugins.blackbox.shields.files.sandbox import permissions, platform
from plugins.blackbox.shields.files.sandbox.brokered import admin
from plugins.blackbox.shields.files.sandbox.packages import jobs
from plugins.blackbox.shields.files.sandbox.permissions import BY_ID
from plugins.blackbox.shields.shield_api import InstanceRef, Peer, ShieldApiError, ShieldContext

CLAUDE_PID = 4242
OWNERS = {CLAUDE_PID: InstanceRef("claude-code", "claude-code:s1")}


@pytest.fixture(autouse=True)
def entry(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    offered = dataclasses.replace(BY_ID[admin.PERMISSION], controllable=True, note="")
    monkeypatch.setitem(BY_ID, admin.PERMISSION, offered)
    monkeypatch.setattr(platform, "connection_pid", lambda seen: CLAUDE_PID)
    return state


@pytest.fixture
def shown(monkeypatch):
    calls: list[tuple[list[str], str]] = []

    def run_as_admin(argv, prompt, folder=""):
        calls.append((list(argv), prompt, folder))
        return 0, "done"
    monkeypatch.setattr(admin, "run_as_admin", run_as_admin)
    return calls


def _context(launched="/"):
    """The asking agent as the dashboard sees it: Claude Code, started in *launched* (security review B2)."""
    return ShieldContext(network_indicators=lambda: None, ask_assistant=lambda message: None, owner_of_pid=OWNERS.get,
                         launch_folder_of_pid=lambda pid, agent: launched, peer=Peer("127.0.0.1", 50001, 9700))


def _ask(argv):
    return api.API.writes["admin"](_context(), {"argv": argv, "cwd": "/"})


def _finished(answer):
    from tests.waiting import wait_until
    wait_until(lambda: jobs.get(answer["job"]).since(0)[2], timeout=5)
    return jobs.get(answer["job"]).since(0)


def test_the_admin_permission_is_asked_by_default_and_never_allowed_for_good():
    permission = BY_ID[admin.PERMISSION]
    assert permission.default is permissions.Mode.ASK and permissions.Mode.ALLOW not in permission.modes


def test_the_system_dialog_shows_the_whole_command_and_the_password_is_the_only_allow(shown):
    answer = _finished(_ask(["launchctl", "kickstart", "-k", "system/com.example.svc"]))
    assert answer[3] == 0
    [(argv, prompt, _folder)] = shown
    assert argv == ["launchctl", "kickstart", "-k", "system/com.example.svc"]
    assert "launchctl kickstart -k system/com.example.svc" in prompt and "Claude Code" in prompt


def test_each_request_is_its_own_dialog_and_its_own_run(shown):
    _finished(_ask(["true"]))
    _finished(_ask(["true"]))
    assert len(shown) == 2


def test_a_blocked_admin_permission_refuses_and_shows_nothing(entry, shown):
    entry["agent_sandbox"] = {"permissions": [{"permission": admin.PERMISSION, "mode": "block"}]}
    with pytest.raises(ShieldApiError) as refused:
        _ask(["true"])
    assert refused.value.status == 403 and shown == []


@pytest.mark.parametrize("argv", [
    ["-u", "someone", "id"], ["-s"], ["-i"], ["-E", "env"], ["--", "true"], [],
    ["echo", "a\nb"], ["echo", "tab\there"], ["echo", "hidden\u202eword"], ["echo", "x" * 2000],
])
def test_only_one_plain_command_that_can_be_shown_whole_is_served(shown, argv):
    with pytest.raises(ShieldApiError) as refused:
        _ask(argv)
    assert refused.value.status == 400 and shown == []


def test_a_machine_that_cannot_run_a_command_as_an_administrator_says_so(monkeypatch):
    monkeypatch.setattr(admin, "run_as_admin", None)
    with pytest.raises(ShieldApiError) as refused:
        _ask(["true"])
    assert refused.value.status == 501 and "this machine" in refused.value.message


def test_the_audit_row_names_the_program_never_the_command_line(monkeypatch, shown):
    rows: list = []
    monkeypatch.setattr(audit, "record_for", lambda *args, **kwargs: rows.append(kwargs))
    _finished(_ask(["/usr/sbin/dseditgroup", "-o", "edit", "-a", "secret-token-123", "admin"]))
    assert rows and rows[0]["detail"]["program"] == "dseditgroup" and "secret-token-123" not in repr(rows)


@pytest.mark.parametrize("endpoint", ["admin", "keychain"])
def test_the_go_betweens_endpoints_pass_the_boundary_without_a_token(endpoint):
    """The sandbox's client holds no token (one connection rule): each go-between endpoint names its asker from the
    connection and decides for that agent, so the dashboard's boundary lets it through as it does brew and open."""
    from plugins.blackbox.dashboard import session_gate
    assert f"/api/shields/file-shield/api/{endpoint}" in session_gate.OPEN_CHANGES



def test_the_command_runs_in_the_callers_folder_and_the_dialog_says_where(shown, tmp_path, monkeypatch):
    """Security review J10 / C5: the go-between passed no folder, so the platform ran every command at "/"; the folder
    is the asker's, and the dialog names it."""
    work = tmp_path / "work"
    work.mkdir()
    answer = api.API.writes["admin"](_context(str(work)), {"argv": ["make", "install"], "cwd": str(work)})
    from tests.waiting import wait_until
    wait_until(lambda: jobs.get(answer["job"]).since(0)[2], timeout=5)
    [(_argv, prompt, folder)] = shown
    assert folder == str(work.resolve()) and f"in {work.resolve()}" in prompt
