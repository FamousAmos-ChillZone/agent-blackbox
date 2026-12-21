"""Linux's ``run_as_admin``: one command a sandboxed agent asked to run as an administrator, run through the system's
own ``pkexec`` (polkit's password dialog), once (``shields/files/sandbox/platform/linux/admin``; DEC-257, 1.9.1 parity).

The broker (``brokered/admin.py``) has parsed the command and asked the person; this is the platform half: what runs,
and only that. Security review of the 1.9.1 everyday sandbox (2026-12-21), each red first:

* C1: a program named through a link is resolved once, checked, and the resolved path is what pkexec runs — a link
  re-pointed while the dialog is up changes nothing; a link into the agent's own files is refused.
* C2 (the Linux half): polkit shortens the command line, so an argument with a run of spaces or a tab is refused.
* C4: what the person approves is what runs — a file or folder the agent can change named as an argument (or as an
  option's value: ``--file=./x``, ``-f./x``) is refused, so are a first word ``NAME=value`` and ``env`` / ``sudo`` /
  ``su`` / ``doas`` / ``login`` / ``pkexec`` as the program.
* C5: it runs in ``/``, never in a folder polkit picks; a relative word that names something in the asker's folder is
  refused (it would mean a different file in ``/``), and the folder must be one absolute folder in its own spelling.

These use the real root-owned system folders of the machine running them (``/usr/bin``); only pkexec and the run
are stand-ins.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.platform.linux import admin

TRUE = os.path.realpath("/usr/bin/true")


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """The system's own folders as they are, a fake pkexec, an agent folder, and a recorded run."""
    agent = Path(os.path.realpath(tmp_path)) / "project"
    agent.mkdir()
    monkeypatch.setattr(admin, "SYSTEM_PATH", "/usr/bin:/bin")
    monkeypatch.setattr(admin, "system_pkexec", lambda: "/usr/bin/pkexec")
    ran: list[dict] = []

    def run(argv, **options):
        ran.append({"argv": list(argv), **options})
        return subprocess.CompletedProcess(argv, 0, stdout="done\n")
    monkeypatch.setattr(admin, "_run", run)
    return {"agent": agent, "ran": ran}


def _refused(result: tuple[int, str], ran: list, words: str) -> None:
    code, output = result
    assert code == admin.REFUSED and words in output and ran == [], (code, output)


def test_the_system_pkexec_runs_the_resolved_system_program_with_its_arguments_only_in_the_root_folder(machine):
    assert admin.run_as_admin(["true", "install", "ripgrep"], "…", str(machine["agent"])) == (0, "done\n")
    [run] = machine["ran"]
    assert run["argv"] == ["/usr/bin/pkexec", TRUE, "install", "ripgrep"]
    assert run["env"] == {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"} and run["cwd"] == "/"
    assert run["stdin"] == subprocess.DEVNULL


def test_a_link_is_resolved_once_and_the_resolved_program_runs_c1(machine):
    """C1: ``~/bin/apt -> /usr/bin/true`` passes as the system's program, and pkexec is handed /usr/bin/true itself, so
    re-pointing the link while the dialog waits changes nothing. A link to the agent's own file is refused."""
    link = machine["agent"] / "apt"
    link.symlink_to(TRUE)
    assert admin.run_as_admin([str(link), "update"], "…")[0] == 0
    assert machine["ran"][0]["argv"][1] == TRUE
    machine["ran"].clear()
    mine = machine["agent"] / "mine"
    mine.write_text("#!/bin/sh\n", encoding="utf-8")
    mine.chmod(0o755)
    link.unlink()
    link.symlink_to(mine)
    _refused(admin.run_as_admin([str(link), "update"], "…"), machine["ran"], "not a program the system installed")


@pytest.mark.parametrize("argv", [["./install.sh"], ["bin/tool", "x"], ["no-such-program"]], ids=["./x", "bin/x", "missing"])
def test_a_relative_or_missing_program_is_never_run(machine, argv):
    _refused(admin.run_as_admin(argv, "…"), machine["ran"], admin.YOURSELF)


@pytest.mark.parametrize("program", ["env", "sudo", "su", "doas", "login", "pkexec", "/usr/bin/env"])
def test_a_program_that_runs_another_or_changes_user_is_never_run_c4(machine, program):
    _refused(admin.run_as_admin([program, "true"], "…"), machine["ran"], "is not run as an administrator")


def test_a_first_word_name_value_is_never_run_c4(machine):
    _refused(admin.run_as_admin(["LD_PRELOAD=/tmp/x.so", "true"], "…"), machine["ran"], "NAME=value")


@pytest.mark.parametrize("form", ["{path}", "--file={path}", "-f{path}", "{folder}"],
                         ids=["the word", "--option=value", "-fvalue", "a folder"])
def test_a_file_or_folder_the_agent_can_change_is_never_handed_to_root_c4(machine, form):
    script = machine["agent"] / "x.sh"
    script.write_text("echo hi\n", encoding="utf-8")
    word = form.format(path=script, folder=machine["agent"])
    _refused(admin.run_as_admin(["true", word], "…"), machine["ran"], "runs a file the agent can change")


def test_a_file_root_holds_may_be_named(machine):
    held = os.path.realpath("/usr/bin/true")
    assert admin.run_as_admin(["true", held, f"--file={held}"], "…")[0] == 0


@pytest.mark.parametrize("word", ["a  b", "a\tb"], ids=["two spaces", "tab"])
def test_an_argument_polkit_would_shorten_or_pad_is_never_run_c2(machine, word):
    _refused(admin.run_as_admin(["true", word], "…"), machine["ran"], "would not show")


@pytest.mark.parametrize("word", ["a\nb", "x\x1b[2Ky", "\u202eexe.txt", "a\x00b"],
                         ids=["newline", "escape", "right-to-left mark", "NUL"])
def test_an_argument_with_a_hidden_or_control_character_is_never_run(machine, word):
    _refused(admin.run_as_admin(["true", word], "…"), machine["ran"], "would not show")


def test_a_relative_word_naming_something_in_the_askers_folder_is_never_run_c5(machine):
    """C5: it runs in /, so ``build`` would be /build, not the agent's ``build``: refused, with ``.`` and ``./x``."""
    (machine["agent"] / "build").mkdir()
    for word in ("build", ".", "./build", "../x"):
        _refused(admin.run_as_admin(["true", word], "…", str(machine["agent"])), machine["ran"], "full path")
    assert admin.run_as_admin(["true", "ripgrep"], "…", str(machine["agent"]))[0] == 0   # no such file there: a name


@pytest.mark.parametrize("folder", ["relative", "/no/such/folder", "{agent}/../project"], ids=["relative", "missing", "not its own spelling"])
def test_the_askers_folder_must_be_one_absolute_folder_in_its_own_spelling_c5(machine, folder):
    _refused(admin.run_as_admin(["true"], "…", folder.format(agent=machine["agent"])), machine["ran"], "working folder")


def test_no_system_pkexec_runs_nothing_and_says_so(machine, monkeypatch):
    monkeypatch.setattr(admin, "system_pkexec", lambda: "")
    _refused(admin.run_as_admin(["true"], "…"), machine["ran"], "pkexec")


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
    code, output = admin.run_as_admin(["true"], "")
    assert code == 127 and "no password dialog" in output and admin.YOURSELF in output


@pytest.mark.skipif(not __import__("sys").platform.startswith("linux"), reason="the facade loads Linux's module on Linux")
def test_the_platform_facade_hands_the_admin_broker_linuxs_runner():
    from plugins.blackbox.shields.files.sandbox import platform
    assert getattr(platform, "run_as_admin", None) is admin.run_as_admin
