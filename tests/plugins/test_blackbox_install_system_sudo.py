"""The installer runs only the system's own sudo, never one found on PATH.

``blackbox-install.sh`` asks the person for their administrator password through sudo, and runs only the
system's own sudo for it. ``blackbox approve`` and ``blackbox uninstall`` have the same rule
(``kernel.admin_prompt.system_sudo``). The contract:

* ``system_program PLACE…`` answers the first place that is the system's own set-user-id program
  (root's, set-user-id, writable by nobody else, in a folder of root's nobody else may write); nothing
  when there is none;
* ``system_sudo`` reads the installer's one list of places, the same list as the Python side
  (``kernel.admin_prompt``'s for Linux), in both installer copies; the environment can not change it;
* with no system sudo, nothing is run as root: ``sudo_with_tty`` says so and fails, ``forget_sudo``
  runs nothing, and the helper check names the reason before an install starts;
* the reason tells three machines apart: no sudo at all, the system's own in a place Blackbox does not
  use, and a program named sudo that is not the system's. None of them is run.
"""

from __future__ import annotations

import os
import re
import shlex
import stat
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox.kernel.admin_prompt.platform import linux as linux_admin
from tests.plugins._blackbox_installer_shell import functions_with_callees

REPO = Path(__file__).resolve().parents[2]
COPIES = (REPO / "plugins" / "blackbox" / "setup" / "blackbox-install.sh", REPO / "scripts" / "blackbox-install.sh")
TEXT = COPIES[0].read_text(encoding="utf-8")


def _bash(body: str, *names: str, provided: tuple[str, ...] = (), env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    script = "set -u\n" + functions_with_callees(TEXT, names, provided=provided) + "\n" + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", **(env or {})})


def _fake_sudo(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "sudo"
    program.write_text("#!/bin/sh\necho FAKE-SUDO-RAN \"$@\"\n", encoding="utf-8")
    program.chmod(0o755)
    return program


def test_a_sudo_of_the_persons_own_is_not_the_systems(tmp_path):
    """Executable is not enough: a program the person owns is refused."""
    fake = _fake_sudo(tmp_path / "bin")
    done = _bash(f"system_program {shlex.quote(str(fake))}; echo \"[$?]\"", "system_program")
    assert done.stdout == "[1]\n", done.stdout + done.stderr


def test_no_system_sudo_is_never_one_found_by_name(tmp_path):
    """A sudo first on PATH is never taken, even when none of the fixed places has one."""
    _fake_sudo(tmp_path / "bin")
    body = "BLACKBOX_SYSTEM_SUDO_PROGRAMS=/nonexistent/sudo\nprintf '[%s]' \"$(system_sudo)\""
    done = _bash(body, "system_sudo", env={"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin"})
    assert done.stdout == "[]", done.stdout + done.stderr


@pytest.mark.skipif(not os.path.exists("/usr/bin/sudo") or os.stat("/usr/bin/sudo").st_uid != 0
                    or not os.stat("/usr/bin/sudo").st_mode & stat.S_ISUID, reason="this machine has no system /usr/bin/sudo")
def test_the_systems_own_sudo_is_found(tmp_path):
    fake = _fake_sudo(tmp_path / "bin")
    done = _bash(f"system_program {shlex.quote(str(fake))} /usr/bin/sudo", "system_program")
    assert done.stdout == "/usr/bin/sudo", done.stdout + done.stderr


def test_the_places_are_the_same_list_as_the_python_side_in_both_copies():
    """One list of places for blackbox approve, blackbox uninstall and the installer."""
    for copy in COPIES:
        found = re.findall(r'^BLACKBOX_SYSTEM_SUDO_PROGRAMS="([^"]*)"$', copy.read_text(encoding="utf-8"), re.MULTILINE)
        assert found and tuple(found[0].split()) == linux_admin.SUDO_PLACES, (copy, found)


def test_the_environment_can_not_change_the_places(tmp_path):
    fake = _fake_sudo(tmp_path / "bin")
    done = subprocess.run(["bash", "-c", f"eval \"$(grep -m1 '^BLACKBOX_SYSTEM_SUDO_PROGRAMS=' {shlex.quote(str(COPIES[0]))})\"; "
                           "printf '%s' \"$BLACKBOX_SYSTEM_SUDO_PROGRAMS\""], capture_output=True, text=True, check=False,
                          env={"PATH": "/usr/bin:/bin", "BLACKBOX_SYSTEM_SUDO_PROGRAMS": str(fake)})
    assert str(fake) not in done.stdout and done.stdout.startswith("/usr/bin/sudo"), done.stdout


def test_with_no_system_sudo_nothing_is_run_as_root_and_the_person_is_told(tmp_path):
    _fake_sudo(tmp_path / "bin")
    stubs = "system_sudo() { return 1; }\nno_system_sudo_reason() { echo 'the reason'; }\nwarn() { echo \"WARN $*\"; }\n"
    done = _bash(stubs + "sudo_with_tty /bin/echo ROOT-RAN; echo \"[$?]\"; forget_sudo; echo \"[$?]\"",
                 "sudo_with_tty", "forget_sudo", provided=("system_sudo", "no_system_sudo_reason", "warn"), env={"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin"})
    assert "ROOT-RAN" not in done.stdout and "FAKE-SUDO-RAN" not in done.stdout, done.stdout
    lines = done.stdout.splitlines()
    assert lines[0].startswith("WARN Nothing was run as root: ") and "the reason" in lines[0], lines
    assert lines[1:] == ["[1]", "[0]"], lines


def _check(tmp_path: Path, folder: Path | None, owned: bool = False) -> tuple[str, str]:
    """The helper check's reason and advice on a machine whose fixed places hold no sudo, with *folder* on PATH.
    *owned*: a sudo there passes for the system's own (a test can not make a program of root's)."""
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("dirname", "ls", "tr", "grep"):
        (tools / name).symlink_to(next(path for path in (f"/usr/bin/{name}", f"/bin/{name}") if os.path.exists(path)))
    path = f"{folder}:{tools}" if folder else str(tools)
    stubs = (f"PATH={shlex.quote(path)}\nsystemd_unavailable() {{ return 1; }}\nid() {{ echo 501; }}\nOS=linux\nBLACKBOX_SYSTEM_SUDO_PROGRAMS='/no/sudo /nor/sudo'\n"
             + (f"system_program() {{ [ \"$1\" = {shlex.quote(str(folder / 'sudo'))} ]; }}\n" if owned and folder else ""))
    done = _bash(stubs + 'reason="$(helper_obstacle)"; printf "%s\\n" "$reason"; helper_advice "$reason"', "helper_obstacle", "helper_advice",
                 provided=("systemd_unavailable", "id", *(("system_program",) if owned else ())))
    assert "FAKE-SUDO-RAN" not in done.stdout + done.stderr, done.stdout
    reason, advice = done.stdout.splitlines()
    return reason, advice


def test_a_machine_with_no_sudo_at_all_is_told_so(tmp_path):
    reason, advice = _check(tmp_path, None)
    assert reason.startswith("sudo is not installed") and "Install sudo" in advice


def test_the_systems_sudo_in_another_place_is_named_with_what_to_do(tmp_path):
    fake = _fake_sudo(tmp_path / "elsewhere")
    reason, advice = _check(tmp_path, fake.parent, owned=True)
    assert f"this machine's sudo is at {fake}" in reason and "/no/sudo, /nor/sudo" in reason
    assert "a link to it at /usr/bin/sudo" in advice


def test_a_sudo_that_is_not_the_systems_is_named_and_the_person_is_warned(tmp_path):
    fake = _fake_sudo(tmp_path / "bin")
    reason, advice = _check(tmp_path, fake.parent)
    assert f"the sudo at {fake} is not the system's own" in reason and "can take your password" in advice
