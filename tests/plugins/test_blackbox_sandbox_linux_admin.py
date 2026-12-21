"""Linux's ``run_as_admin``: one command a sandboxed agent asked to run as an administrator, run through the system's
own ``pkexec`` (polkit's password dialog), once (``shields/files/sandbox/platform/linux/admin``; DEC-257, 1.9.1 parity).

The broker (``brokered/admin.py``) has parsed the command (sudo's own options and hidden characters refused) and the
sandbox permission ``admin-commands`` allows asking. This is the platform half: what runs, and only that.

* Only the system's pkexec runs: root's, set-user-id, in folders only root can write (never one an agent put on PATH).
* The program is looked up on a fixed system PATH, never the agent's, and must be one root installed: an agent can
  not plant a program named ``apt`` and have the person approve "apt …" that runs its code as root.
* Nothing is handed to pkexec but the program and its arguments; the environment is cleared.
* No password dialog in the session (a server reached over ssh has no polkit agent) is said plainly, never a hang.
"""

from __future__ import annotations

import os
import stat
import subprocess

import pytest

from plugins.blackbox.shields.files.sandbox.platform.linux import admin


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A system folder (root's in this test) holding apt, an agent's bin with its own apt, and a recorded runner."""
    system, agent_bin = tmp_path / "usr-bin", tmp_path / "agent-bin"
    system.mkdir()
    agent_bin.mkdir()
    for folder in (system, agent_bin):
        program = folder / "apt"
        program.write_text("#!/bin/sh\n", encoding="utf-8")
        program.chmod(0o755)
    pkexec = system / "pkexec"
    pkexec.write_text("", encoding="utf-8")
    monkeypatch.setattr(admin, "SYSTEM_PATH", str(system))
    monkeypatch.setattr(admin, "held_by_root", lambda path: os.path.realpath(path).startswith(str(system)))
    monkeypatch.setattr(admin, "system_pkexec", lambda: str(pkexec))
    monkeypatch.setenv("PATH", f"{agent_bin}:{os.environ.get('PATH', '')}")
    ran: list[dict] = []

    def run(argv, **options):
        ran.append({"argv": list(argv), **options})
        return subprocess.CompletedProcess(argv, 0, stdout="done\n")
    monkeypatch.setattr(admin, "_run", run)
    return {"system": system, "agent_bin": agent_bin, "pkexec": str(pkexec), "ran": ran}


def test_the_system_pkexec_runs_the_program_the_system_installed_with_its_arguments_only(machine):
    code, output = admin.run_as_admin(["apt", "install", "ripgrep"], "Blackbox: Claude Code wants to run this …")
    assert (code, output) == (0, "done\n")
    [run] = machine["ran"]
    assert run["argv"] == [machine["pkexec"], str(machine["system"] / "apt"), "install", "ripgrep"]
    assert run["env"] == {"PATH": str(machine["system"]), "LANG": "C.UTF-8"}
    assert run["stdin"] == subprocess.DEVNULL and run["timeout"] == admin.ADMIN_SECONDS


@pytest.mark.parametrize("argv", [["./install.sh"], ["bin/tool", "x"]], ids=["./install.sh", "bin/tool"])
def test_a_relative_program_is_never_run(machine, argv):
    code, output = admin.run_as_admin(argv, "")
    assert code == admin.REFUSED and "run it yourself" in output and machine["ran"] == []


def test_a_program_only_on_the_agents_path_or_not_the_systems_is_never_run(machine):
    """The agent's own ``apt`` is first on its PATH; only the system's is ever taken, and a program root did not
    install is refused even when named by its full path."""
    assert admin.run_as_admin(["apt", "update"], "")[0] == 0
    assert machine["ran"][0]["argv"][1] == str(machine["system"] / "apt")
    machine["ran"].clear()
    code, output = admin.run_as_admin([str(machine["agent_bin"] / "apt"), "update"], "")
    assert code == admin.REFUSED and "not a program the system installed" in output and machine["ran"] == []
    code, _ = admin.run_as_admin(["no-such-program"], "")
    assert code == admin.REFUSED and machine["ran"] == []


@pytest.mark.parametrize("word", ["a\nb", "x\x1b[2Ky", "\u202eexe.txt", "a\x00b"],
                         ids=["newline", "escape", "right-to-left mark", "NUL"])
def test_an_argument_with_a_hidden_or_control_character_is_never_run(machine, word):
    code, output = admin.run_as_admin(["apt", "install", word], "")
    assert code == admin.REFUSED and "would not show" in output and machine["ran"] == []


def test_no_system_pkexec_runs_nothing_and_says_so(machine, monkeypatch):
    monkeypatch.setattr(admin, "system_pkexec", lambda: "")
    code, output = admin.run_as_admin(["apt", "update"], "")
    assert code == admin.REFUSED and "pkexec" in output and machine["ran"] == []


def test_only_a_set_user_id_pkexec_root_holds_is_the_systems(tmp_path, monkeypatch):
    plain, setuid = tmp_path / "plain", tmp_path / "setuid"
    for path in (plain, setuid):
        path.write_text("", encoding="utf-8")
    plain.chmod(0o755)
    setuid.chmod(0o755 | stat.S_ISUID)
    monkeypatch.setattr(admin, "held_by_root", lambda path: True)
    monkeypatch.setattr(admin, "PKEXEC_PLACES", (str(tmp_path / "missing"), str(plain), str(setuid)))
    assert admin.system_pkexec() == str(setuid)
    monkeypatch.setattr(admin, "held_by_root", lambda path: False)   # the person's own, set-user-id or not
    assert admin.system_pkexec() == ""


def test_a_session_without_a_password_dialog_is_said_plainly(machine, monkeypatch):
    monkeypatch.setattr(admin, "_run", lambda argv, **options: subprocess.CompletedProcess(
        argv, 127, stdout="Error executing command as another user: No authentication agent found.\n"))
    code, output = admin.run_as_admin(["apt", "update"], "")
    assert code == 127 and "no password dialog" in output and "run it yourself" in output


def test_a_dialog_nobody_answers_ends_and_its_output_is_bounded(machine, monkeypatch):
    def slow(argv, **options):
        raise subprocess.TimeoutExpired(argv, options["timeout"])
    monkeypatch.setattr(admin, "_run", slow)
    code, output = admin.run_as_admin(["apt", "update"], "")
    assert code == admin.TIMED_OUT and "nobody answered" in output
    monkeypatch.setattr(admin, "_run", lambda argv, **options: subprocess.CompletedProcess(argv, 0, stdout="x" * (admin.MAX_OUTPUT * 2)))
    assert len(admin.run_as_admin(["apt", "update"], "")[1]) <= admin.MAX_OUTPUT + 200


@pytest.mark.skipif(not __import__("sys").platform.startswith("linux"), reason="the facade loads Linux's module on Linux")
def test_the_platform_facade_hands_the_admin_broker_linuxs_runner():
    from plugins.blackbox.shields.files.sandbox import platform
    assert getattr(platform, "run_as_admin", None) is admin.run_as_admin
