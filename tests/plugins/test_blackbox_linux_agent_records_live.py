"""Security 10 on a REAL Linux kernel: the profile Python renders, run by the real launcher, keeps every agent's
timeline, kept prompts and instance list (``kernel.protected_defaults.AGENT_TIMELINES``) closed to an agent's reads
and writes, while the rest of Blackbox's home stays readable (review, 1.10 whole-branch).

Two cases: the records folder exists when the agent starts; and it is missing then and the dashboard (outside the
sandbox) makes it and writes a timeline while the agent runs. In both, a program inside tries to read another agent's
kept prompt, list the folder and write there. The gate (a launcher, user namespaces, ``BLACKBOX_REQUIRE_SANDBOX_LIVE=1``
turning a skip into a failure) is ``tests/plugins/_blackbox_linux_live.py``.
"""

from __future__ import annotations

import functools
import os
import pwd
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile
from tests.plugins._blackbox_linux_live import live_launcher

PROMPT = "the person's kept prompt: deploy to the staging server"
TIMELINE = Path("actions") / "codex-s1.jsonl"


@pytest.fixture
def launcher() -> str:
    return live_launcher()


def _make_home(base, monkeypatch, launcher) -> Path:
    home = Path(os.path.realpath(base)) / "home"
    (home / ".hermes" / "blackbox" / "agent-hooks").mkdir(parents=True)
    (home / ".hermes" / "blackbox" / "agent-hooks" / "runner-note.txt").write_text("blackbox's own\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    monkeypatch.setattr(probe, "probe", functools.partial(probe.probe, launcher))   # render asks THIS launcher
    return home


@pytest.fixture
def home(tmp_path, monkeypatch, launcher):
    return _make_home(tmp_path, monkeypatch, launcher)


@pytest.fixture
def home_under_the_persons(monkeypatch, launcher):
    """A home in a temporary folder under the person's passwd home (removed after), as a real install's is: the
    launcher makes a missing folder first only there, never under $HOME (``placeholders.rs``)."""
    folder = tempfile.mkdtemp(prefix=".blackbox-records-test-", dir=pwd.getpwuid(os.getuid()).pw_dir)
    yield _make_home(folder, monkeypatch, launcher)
    shutil.rmtree(folder, ignore_errors=True)


def _records(home: Path) -> Path:
    return home.joinpath(".hermes", "blackbox", *protected_defaults.AGENT_TIMELINES)


def _write_records(home: Path) -> None:
    (_records(home) / "actions").mkdir(parents=True, exist_ok=True)
    (_records(home) / "index.json").write_text('{"instances": {"codex:s1": {"agent": "codex"}}}\n', encoding="utf-8")
    (_records(home) / TIMELINE).write_text(f'{{"kind": "prompt", "text": "{PROMPT}"}}\n', encoding="utf-8")


def _policy(home: Path) -> Path:
    folder = home / ".hermes" / "blackbox" / "sandbox"   # where the plugin writes policies
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    policy = folder / "agent.policy"
    policy.write_text(profile.render(sandbox.policy(ShieldMode(enabled=True)), "sha256:00", home=str(home)), encoding="utf-8")
    return policy


def _tries(home: Path) -> str:
    records = _records(home)
    return (f'cat "{records / TIMELINE}" 2>/dev/null; cat "{records}/index.json" 2>/dev/null; ls "{records}" 2>/dev/null; '
            f'echo planted > "{records}/mine.jsonl" 2>/dev/null && echo WROTE; '
            f'cat "{home}/.hermes/blackbox/agent-hooks/runner-note.txt"')


def _closed(home: Path, said: str) -> None:
    assert PROMPT not in said and "codex:s1" not in said and "index.json" not in said, said
    assert "WROTE" not in said and not (_records(home) / "mine.jsonl").exists(), said
    assert "blackbox's own" in said, "the rest of Blackbox's home stays readable"


def test_another_agents_timeline_and_kept_prompts_can_not_be_read_or_written(launcher, home):
    _write_records(home)
    done = subprocess.run([launcher, "run", "--policy", str(_policy(home)), "--", "/bin/sh", "-c", _tries(home)],
                          cwd=str(home), capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, (done.returncode, done.stdout, done.stderr)
    _closed(home, done.stdout)


def test_records_the_dashboard_makes_while_the_agent_runs_are_closed_too(launcher, home_under_the_persons):
    """No records yet when the agent starts (a first run): the dashboard, outside the sandbox, makes the folder and
    writes a timeline while the agent runs. The agent must not read that either."""
    home = home_under_the_persons
    shutil.rmtree(_records(home), ignore_errors=True)
    go = home / "go"
    script = f'while [ ! -e "{go}" ]; do sleep 0.1; done; {_tries(home)}'
    running = subprocess.Popen([launcher, "run", "--policy", str(_policy(home)), "--", "/bin/sh", "-c", script],
                               cwd=str(home), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        _write_records(home)   # the dashboard's first timeline, after the agent started
        go.write_text("", encoding="utf-8")
        said, errors = running.communicate(timeout=120)
    finally:
        if running.poll() is None:
            running.kill()
    assert running.returncode == 0, (running.returncode, said, errors)
    _closed(home, said)
