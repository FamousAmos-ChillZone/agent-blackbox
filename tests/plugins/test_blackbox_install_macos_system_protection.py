"""On macOS the installer installs system protection BY DEFAULT, with an opt-out (founder decision,
safer defaults; LOOP-001 cycle 42; Theo's review folded with G42.1).

The agent attack this closes: without the helper, a Mac's agents have no Threat Firewall, no DNS
Shield and no per-agent internet limit (the proxy is the helper's). The real
``want_system_protection`` from the installer is run with stand-ins for the person's terminal:
- Enter at the short prompt installs it.
- "n" skips it and is remembered.
- Nobody answering (an unattended tmux, expect or ssh pty) is a no, never sudo unattended.
- A remembered decline keeps every later run (an upgrade, a reinstall) from reaching sudo until
  --system-protection.
- No terminal: no. Linux keeps asking (the Linux engineer's installer).
"""

from __future__ import annotations

import shutil
import subprocess

import pytest

from tests.plugins.test_blackbox_installer_boot import _top_level_function


def _wants(tmp_path, os_name: str, setting: str, terminal: bool, answer: str | None = "") -> tuple[bool, str]:
    """Runs want_system_protection; *answer* is what the person types (None: nobody answers in time)."""
    if shutil.which("bash") is None:
        pytest.skip("needs bash")
    reply = "return 1" if answer is None else f"printf '%s' '{answer}'"
    script = "\n".join([
        "step() { echo \"STEP $*\"; }", f"OS={os_name}", f"BLACKBOX_SYSTEM_PROTECTION={setting}",
        f"BLACKBOX_HOME='{tmp_path}/bb'", "BLACKBOX_ADMIN_PROMPT='macOS asks for your password'",
        "BLACKBOX_SYSTEM_PROTECTION_PROMPT_SECONDS=0",
        f"BLACKBOX_SYSTEM_PROTECTION_DECLINED='{tmp_path}/bb/system-protection-declined'",
        _top_level_function("blackbox_remember_declined"), _top_level_function("want_system_protection"),
        f"blackbox_terminal_here() {{ return {0 if terminal else 1}; }}",
        f"blackbox_terminal_answer() {{ {reply}; }}",
        "if want_system_protection </dev/null; then echo YES; else echo NO; fi",
    ])
    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)
    return done.stdout.strip().endswith("YES"), done.stdout


def test_enter_at_the_short_prompt_installs_it_by_default(tmp_path):
    yes, said = _wants(tmp_path, "macos", "ask", terminal=True, answer="")
    assert yes and "installed by default" in said, said


def test_nobody_answering_is_a_no_never_sudo_unattended(tmp_path):
    yes, said = _wants(tmp_path, "macos", "ask", terminal=True, answer=None)
    assert not yes and "never unattended" in said


def test_a_decline_is_remembered_and_a_later_run_never_reaches_sudo(tmp_path):
    assert _wants(tmp_path, "macos", "ask", terminal=True, answer="n")[0] is False
    assert (tmp_path / "bb" / "system-protection-declined").exists()
    yes, said = _wants(tmp_path, "macos", "ask", terminal=True, answer="")   # an upgrade or a rerun later
    assert not yes and "declined it before" in said


@pytest.mark.parametrize("setting", ["no", "NO", "false", "0"])
def test_the_opt_out_flag_is_remembered_too(tmp_path, setting):
    assert _wants(tmp_path, "macos", setting, terminal=True)[0] is False
    assert (tmp_path / "bb" / "system-protection-declined").exists()


def test_an_explicit_system_protection_overrides_and_clears_the_decline(tmp_path):
    _wants(tmp_path, "macos", "no", terminal=True)
    assert _wants(tmp_path, "macos", "yes", terminal=True)[0] is True
    assert not (tmp_path / "bb" / "system-protection-declined").exists()


def test_without_a_terminal_it_is_never_installed(tmp_path):
    yes, said = _wants(tmp_path, "macos", "ask", terminal=False)
    assert not yes and "dashboard" in said


def test_linux_still_asks_and_silence_is_no(tmp_path):
    assert _wants(tmp_path, "linux", "ask", terminal=True)[0] is False
