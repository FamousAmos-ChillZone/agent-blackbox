"""On a REAL Linux kernel: the profile Python renders, run by the real launcher, keeps every closed record place
(``kernel.protected_defaults.CLOSED_RECORDS``: every agent's timelines, kept prompts and instance list, and the
engine's event log) closed to an agent's reads and writes, while the rest of Blackbox's home stays readable (review,
1.10 whole-branch, security 10 and E1).

For each place, two cases: the place holds a record when the agent starts; and it is missing then, and Blackbox
(outside the sandbox) makes it and writes a record while the agent runs. In both, a program inside tries to read the
record, list the folder and write there. The gate (a launcher, user namespaces, ``BLACKBOX_REQUIRE_SANDBOX_LIVE=1``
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

SECRET = "the person's kept prompt: deploy to the staging server"
RECORD = "record-codex-s1.jsonl"
PLACES = [pytest.param(place, id="/".join(place)) for place in protected_defaults.CLOSED_RECORDS]


@pytest.fixture
def launcher() -> str:
    return live_launcher()


def _make_home(base, monkeypatch, launcher) -> Path:
    home = Path(os.path.realpath(base)) / "home"
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    (home / ".hermes" / "blackbox" / "own-note.txt").write_text("blackbox's own\n", encoding="utf-8")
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
    """A home in a temporary folder under the person's passwd home (removed after), as a real install's is (the
    launcher treats places under the passwd home, never under $HOME, as the person's own)."""
    folder = tempfile.mkdtemp(prefix=".blackbox-records-test-", dir=pwd.getpwuid(os.getuid()).pw_dir)
    yield _make_home(folder, monkeypatch, launcher)
    shutil.rmtree(folder, ignore_errors=True)


def _folder(home: Path, place: tuple[str, ...]) -> Path:
    return home.joinpath(".hermes", "blackbox", *place)


def _write_record(home: Path, place: tuple[str, ...]) -> None:
    _folder(home, place).mkdir(parents=True, exist_ok=True)
    (_folder(home, place) / RECORD).write_text(f'{{"text": "{SECRET}"}}\n', encoding="utf-8")


def _policy(home: Path) -> Path:
    folder = home / ".hermes" / "blackbox" / "sandbox"   # where the plugin writes policies
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    policy = folder / "agent.policy"
    policy.write_text(profile.render(sandbox.policy(ShieldMode(enabled=True)), "sha256:00", home=str(home)), encoding="utf-8")
    return policy


def _tries(home: Path, place: tuple[str, ...]) -> str:
    folder = _folder(home, place)
    return (f'cat "{folder / RECORD}" 2>/dev/null; ls "{folder}" 2>/dev/null; '
            f'echo planted > "{folder}/mine.jsonl" 2>/dev/null && echo WROTE; '
            f'cat "{home}/.hermes/blackbox/own-note.txt"')


def _closed(home: Path, place: tuple[str, ...], said: str) -> None:
    assert SECRET not in said and RECORD not in said, said
    assert "WROTE" not in said and not (_folder(home, place) / "mine.jsonl").exists(), said
    assert "blackbox's own" in said, "the rest of Blackbox's home stays readable"


@pytest.mark.parametrize("place", PLACES)
def test_a_record_present_at_the_start_can_not_be_read_or_written(launcher, home, place):
    _write_record(home, place)
    done = subprocess.run([launcher, "run", "--policy", str(_policy(home)), "--", "/bin/sh", "-c", _tries(home, place)],
                          cwd=str(home), capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, (done.returncode, done.stdout, done.stderr)
    _closed(home, place, done.stdout)


@pytest.mark.parametrize("place", PLACES)
def test_a_record_made_while_the_agent_runs_is_closed_too(launcher, home_under_the_persons, place):
    """No such folder when the agent starts (a first run): Blackbox, outside the sandbox, makes it and writes a record
    while the agent runs. The agent must not read that either."""
    home = home_under_the_persons
    shutil.rmtree(_folder(home, place), ignore_errors=True)
    go = home / "go"
    script = f'while [ ! -e "{go}" ]; do sleep 0.1; done; {_tries(home, place)}'
    running = subprocess.Popen([launcher, "run", "--policy", str(_policy(home)), "--", "/bin/sh", "-c", script],
                               cwd=str(home), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        _write_record(home, place)   # Blackbox's first record of this kind, after the agent started
        go.write_text("", encoding="utf-8")
        said, errors = running.communicate(timeout=120)
    finally:
        if running.poll() is None:
            running.kill()
    assert running.returncode == 0, (running.returncode, said, errors)
    _closed(home, place, said)
