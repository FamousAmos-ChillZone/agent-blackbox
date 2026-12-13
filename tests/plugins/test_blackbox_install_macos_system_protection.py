"""On macOS the installer installs system protection BY DEFAULT, with an opt-out (founder decision,
safer defaults; LOOP-001 cycle 42; DEC-PENDING-89ac18).

The agent attack this closes: without the helper, a Mac's agents have no Threat Firewall, no DNS
Shield and no per-agent internet limit (the proxy is the helper's). An install that only ASKED and
took silence for no left most Macs without them. The real ``want_system_protection`` from the
installer is run with a stand-in for the terminal check. It answers yes on macOS when a terminal is
there for the one admin password, unless the person opted out. It answers no without a terminal (a
root install never happens unattended). Linux keeps asking (the Linux engineer's installer).
"""

from __future__ import annotations

import shutil
import subprocess

import pytest

from tests.plugins.test_blackbox_installer_boot import _top_level_function


def _wants(os_name: str, setting: str, terminal: bool) -> tuple[bool, str]:
    if shutil.which("bash") is None:
        pytest.skip("needs bash")
    script = "\n".join([
        "step() { echo \"STEP $*\"; }", f"OS={os_name}", f"BLACKBOX_SYSTEM_PROTECTION={setting}",
        "BLACKBOX_ADMIN_PROMPT='macOS asks for your password'", "BLACKBOX_SYSTEM_PROTECTION_PROMPT_SECONDS=0",
        _top_level_function("want_system_protection"),
        f"blackbox_terminal_here() {{ return {0 if terminal else 1}; }}",
        "exec 9>/dev/null", "if want_system_protection </dev/null; then echo YES; else echo NO; fi",
    ])
    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)
    return done.stdout.strip().endswith("YES"), done.stdout


def test_macos_installs_system_protection_by_default_with_a_terminal():
    yes, said = _wants("macos", "ask", terminal=True)
    assert yes, said
    assert "--no-system-protection" in said, "the opt-out is said"


@pytest.mark.parametrize("setting", ["no", "NO", "false", "0"])
def test_the_person_can_opt_out(setting):
    assert _wants("macos", setting, terminal=True)[0] is False


def test_without_a_terminal_it_is_never_installed_unattended():
    yes, said = _wants("macos", "ask", terminal=False)
    assert not yes and "dashboard" in said


def test_linux_still_asks_and_silence_is_no():
    assert _wants("linux", "ask", terminal=True)[0] is False
