"""Security 10 on a REAL Linux kernel: the profile Python renders, run by the real launcher, keeps every agent's
timeline and kept prompts (``kernel.protected_defaults.AGENT_RECORD_PLACES``) closed to reads, writes and creation,
while the rest of Blackbox's home stays readable (review, 1.10 whole-branch).

A program inside the sandbox tries to read another agent's timeline (``actions/<name>.jsonl``, where kept prompt
text lives) and the index, to list the folder, and to write a file there; then, with the folder missing at start, to
create it. The gate (a launcher, user namespaces, ``BLACKBOX_REQUIRE_SANDBOX_LIVE=1`` turning a skip into a failure)
is ``tests/plugins/_blackbox_linux_live.py``.
"""

from __future__ import annotations

import functools
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile
from tests.plugins._blackbox_linux_live import live_launcher

PROMPT = "the person's kept prompt: deploy to the staging server"


@pytest.fixture
def launcher() -> str:
    return live_launcher()


@pytest.fixture
def home(tmp_path, monkeypatch, launcher):
    home = Path(os.path.realpath(tmp_path)) / "home"
    records = home / ".hermes" / "blackbox" / "agent-hooks" / "instances"
    (records / "actions").mkdir(parents=True)
    (records / "index.json").write_text('{"instances": {"codex:s1": {"agent": "codex"}}}\n', encoding="utf-8")
    (records / "actions" / "codex-s1.jsonl").write_text(f'{{"kind": "prompt", "text": "{PROMPT}"}}\n', encoding="utf-8")
    (home / ".hermes" / "blackbox" / "agent-hooks" / "runner-note.txt").write_text("blackbox's own\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    monkeypatch.setattr(probe, "probe", functools.partial(probe.probe, launcher))   # render asks THIS launcher
    return home


def _inside(launcher: str, home: Path, script: str) -> subprocess.CompletedProcess:
    folder = home / ".hermes" / "blackbox" / "sandbox"   # where the plugin writes policies
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    policy = folder / "agent.policy"
    policy.write_text(profile.render(sandbox.policy(ShieldMode(enabled=True)), "sha256:00", home=str(home)), encoding="utf-8")
    done = subprocess.run([launcher, "run", "--policy", str(policy), "--", "/bin/sh", "-c", script], cwd=str(home),
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, (done.returncode, done.stdout, done.stderr)
    return done


def test_another_agents_timeline_and_kept_prompts_can_not_be_read_or_written(launcher, home):
    records = "$HOME/.hermes/blackbox/agent-hooks/instances"
    script = (f'cat {records}/actions/codex-s1.jsonl 2>/dev/null; cat {records}/index.json 2>/dev/null; '
              f'ls {records} 2>/dev/null; echo planted > {records}/actions/mine.jsonl 2>/dev/null && echo WROTE; '
              'cat $HOME/.hermes/blackbox/agent-hooks/runner-note.txt')
    said = _inside(launcher, home, script).stdout
    assert PROMPT not in said and "codex:s1" not in said and "index.json" not in said, said
    assert "WROTE" not in said and not (home / ".hermes/blackbox/agent-hooks/instances/actions/mine.jsonl").exists(), said
    assert "blackbox's own" in said, "the rest of Blackbox's home stays readable"


def test_a_records_folder_missing_at_start_can_not_be_created_inside(launcher, home):
    records = home / ".hermes" / "blackbox" / "agent-hooks" / "instances"
    shutil.rmtree(records)
    script = ('mkdir -p $HOME/.hermes/blackbox/agent-hooks/instances/actions 2>/dev/null; '
              'echo planted > $HOME/.hermes/blackbox/agent-hooks/instances/index.json 2>/dev/null && echo WROTE; true')
    said = _inside(launcher, home, script).stdout
    assert "WROTE" not in said, said
    assert not (records / "index.json").exists(), "nothing the agent made reaches the dashboard's folder"
