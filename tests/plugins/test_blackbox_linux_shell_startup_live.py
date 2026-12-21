"""DEC-261 on a REAL Linux kernel: the profile Python renders, run by the real launcher, lets a sandboxed program write
the shell's own start files only where shell-startup allows, and never the editors' (security review of the 1.9.1
everyday sandbox: the real-kernel test for b76066e71a, with G2).

The unit tests (``test_blackbox_linux_shell_startup_open.py``) read the profile's text; this one proves its effect. It
renders the profile from the person's settings through the production ``permissions.allowances()``, hands it to
``blackbox-sandbox run``, and has a program inside append to ``~/.bashrc``, ``~/.zshrc`` and ``~/.vimrc``:

* allowed: both shell files take the line, ``~/.vimrc`` refuses it and keeps its text;
* blocked: all three refuse it and keep their text.

It needs a launcher: the installed one (``profile.SANDBOX``), or ``BLACKBOX_SANDBOX`` naming a built one
(``plugins/blackbox/helper/target/debug/blackbox-sandbox``), and unprivileged user namespaces. Without them it skips;
with ``BLACKBOX_REQUIRE_NETNS=1`` (LES-257) a skip is a failure, so an early return never reads as a pass. WHY the live
lane runs this file directly on its Linux bench (``BLACKBOX_REQUIRE_NETNS=1 BLACKBOX_SANDBOX=… python -m pytest``, a
disposable bench only): ``scripts/run_tests.sh`` starts tests under ``env -i``, so neither variable reaches them there,
and under the runner the file runs only where the launcher is installed.
"""

from __future__ import annotations

import functools
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions.model import Mode, Rule, Settings
from plugins.blackbox.shields.files.sandbox.platform.linux import closing, probe, profile

REQUIRED = os.environ.get("BLACKBOX_REQUIRE_NETNS") == "1"
LAUNCHER = os.environ.get("BLACKBOX_SANDBOX") or profile.SANDBOX
LINE = "echo from-the-agent"
WRITES = ".bashrc .zshrc .vimrc"


def _cannot_run(why: str) -> None:
    if REQUIRED:
        pytest.fail(f"BLACKBOX_REQUIRE_NETNS=1, and the real-kernel shell-startup test can not run: {why}")
    pytest.skip(why)


@pytest.fixture
def launcher() -> str:
    if not sys.platform.startswith("linux"):
        _cannot_run("the Linux launcher runs only on Linux")
    if not os.access(LAUNCHER, os.X_OK):
        _cannot_run(f"no launcher at {LAUNCHER} (set BLACKBOX_SANDBOX to a built blackbox-sandbox)")
    answer = json.loads(subprocess.run([LAUNCHER, "probe"], capture_output=True, text=True, timeout=60, check=False).stdout or "{}")
    if answer.get("userns") is not True:
        _cannot_run(f"no unprivileged user namespaces here ({answer.get('why')})")
    return LAUNCHER


@pytest.fixture
def home(tmp_path, monkeypatch, launcher):
    home = Path(os.path.realpath(tmp_path)) / "home"
    home.mkdir()
    for name in WRITES.split():
        (home / name).write_text("# the person's\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    monkeypatch.setattr(probe, "probe", functools.partial(probe.probe, launcher))   # render asks THIS launcher
    return home


def _run_inside(launcher: str, home: Path, mode: Mode, writes: str = WRITES) -> dict[str, str]:
    """Render from settings with shell-startup at *mode*, run the appends inside; each file's text after."""
    allowed = permissions.allowances(Settings(rules=(Rule(closing.SHELL_STARTUP_PERMISSION, mode),)), "claude-code", str(home))
    folder = home / ".hermes" / "blackbox" / "sandbox"   # where the plugin writes policies: the launcher refuses one elsewhere
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    policy = folder / "agent.policy"
    policy.write_text(profile.render(sandbox.policy(ShieldMode(enabled=True)), "sha256:00", allowed, str(home)), encoding="utf-8")
    script = f'for f in {writes}; do {LINE} >> "$HOME/$f" 2>/dev/null && echo "$f wrote" || echo "$f refused"; done'
    done = subprocess.run([launcher, "run", "--policy", str(policy), "--", "/bin/sh", "-c", script], cwd=str(home),
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, (done.returncode, done.stdout, done.stderr)
    return {name: (home / name).read_text(encoding="utf-8") for name in writes.split()} | {"said": done.stdout}


def test_where_shell_startup_allows_the_shell_files_take_the_line_and_vimrc_refuses_it(launcher, home):
    after = _run_inside(launcher, home, Mode.ALLOW)
    assert "from-the-agent" in after[".bashrc"] and "from-the-agent" in after[".zshrc"], after
    assert after[".vimrc"] == "# the person's\n" and ".vimrc refused" in after["said"], after


def test_where_shell_startup_is_blocked_every_start_file_refuses_the_line(launcher, home):
    after = _run_inside(launcher, home, Mode.BLOCK)
    for name in WRITES.split():
        assert after[name] == "# the person's\n" and f"{name} refused" in after["said"], (name, after)


def test_a_bashrc_linked_to_an_agents_hook_settings_stays_refused_where_shell_startup_allows(launcher, home):
    """Security review of eng/everyday-linux-lina-3 (High): a planted ``~/.bashrc -> ~/.claude/settings.json`` must
    not open the hook settings. Written through the link and directly, both are refused and the settings keep their
    text; a plain shell file still takes the line."""
    hooks = home / ".claude" / "settings.json"
    hooks.parent.mkdir()
    hooks.write_text('{"hooks": "the person\'s"}\n', encoding="utf-8")
    (home / ".bashrc").unlink()
    (home / ".bashrc").symlink_to(hooks)
    after = _run_inside(launcher, home, Mode.ALLOW, writes=".bashrc .claude/settings.json .zshrc")
    assert hooks.read_text(encoding="utf-8") == '{"hooks": "the person\'s"}\n', after
    assert ".bashrc refused" in after["said"] and ".claude/settings.json refused" in after["said"], after
    assert "from-the-agent" in after[".zshrc"], after
