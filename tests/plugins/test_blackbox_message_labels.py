"""The pre-push guard refuses new commit messages that name the team's internal labels
(``plugins/blackbox/devtools/message_labels.py``, DEC-307).

Why: internal team labels reached commit messages on the public fork. The decision was to
rewrite nothing already pushed and to stop new ones at the push.

Contracts:
- a push whose new commits name a label is refused by the installed hook, and the remote keeps
  what it had; a clean push goes through;
- only commits the remote does not have are judged, so history already pushed never blocks a
  later push;
- a label matches as a capitalised whole word: a lower-case word spelling it does not;
- the labels come from Foreman's directory text, one per person's line;
- without a label list the push is refused as unchecked (exit 2), never let through;
- the installed hook runs its own copy, so a branch without the tool is still judged;
- installing never replaces another program's pre-push hook.

The labels here are made up. The real ones are read live at push time and never committed.
Every repository is a temporary one, with a local bare remote. Nothing reaches the network.
"""
from __future__ import annotations

import importlib.util
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "devtools" / "message_labels.py"

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the installed hook is a sh script")


def _load():
    spec = importlib.util.spec_from_file_location("bb_message_labels", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


message_labels = _load()

#: Made-up labels, in the directory's own shape (see DIRECTORY_LINE).
DIRECTORY_TEXT = (
    "THE ORGANISATION \u2014 Example (the directory):\n"
    "  YOU ARE Zorblat \u2014 Maintainer, Open Source department.\n"
    "  Your manager: Project Manager \u2014 Project Manager.\n"
    "Review:\n"
    "  Quexa \u2014 Reviewer \u00b7 owns: code review\n"
    "  Project Manager \u2014 Project Manager [manager] \u00b7 owns: assignments\n"
)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A clone with the guard installed (its own copy of the script) and a local bare remote."""
    for name, value in {"HOME": str(tmp_path), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
                        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid"}.items():
        monkeypatch.setenv(name, value)
    labels = tmp_path / "labels.txt"
    labels.write_text("# made-up labels\nZorblat\nQuexa\n", encoding="utf-8")
    monkeypatch.setenv("BLACKBOX_TEAM_LABELS_FILE", str(labels))
    remote, work = tmp_path / "remote.git", tmp_path / "work"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
    tool = work / "plugins" / "blackbox" / "devtools" / "message_labels.py"
    tool.parent.mkdir(parents=True)
    tool.write_bytes(SCRIPT.read_bytes())
    _git(work, "remote", "add", "origin", str(remote))
    _commit(work, "start: the tool")
    _git(work, "push", "-q", "origin", "main")
    installed = subprocess.run([sys.executable, str(tool), "--install-hook"], cwd=work, capture_output=True, text=True,
                               encoding="utf-8", check=False)
    assert installed.returncode == 0, installed.stdout + installed.stderr
    return work


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, encoding="utf-8", check=False)


def _commit(repo: Path, message: str) -> None:
    (repo / "change.txt").write_text(message, encoding="utf-8")
    _git(repo, "add", "-A")
    assert _git(repo, "commit", "-q", "-m", message).returncode == 0


def _remote_head(repo: Path) -> str:
    return _git(repo, "ls-remote", "origin", "refs/heads/main").stdout.split()[0]


def test_a_push_naming_a_label_is_refused_and_the_remote_keeps_what_it_had(repo):
    before = _remote_head(repo)
    _commit(repo, "fix: the parser, as Quexa asked\n\nDirected-By: human")
    pushed = _git(repo, "push", "origin", "main")
    assert pushed.returncode != 0
    assert "names: Quexa" in pushed.stderr
    assert _remote_head(repo) == before


def test_a_clean_push_goes_through(repo):
    _commit(repo, "fix: the parser reads a quoted word\n\nDirected-By: human")
    assert _git(repo, "push", "origin", "main").returncode == 0
    assert _remote_head(repo) == _git(repo, "rev-parse", "HEAD").stdout.strip()


def test_history_already_on_the_remote_never_blocks_a_later_push(repo):
    _commit(repo, "docs: a note for Zorblat")
    assert _git(repo, "push", "--no-verify", "origin", "main").returncode == 0     # already public
    _commit(repo, "docs: a plain follow-up")
    assert _git(repo, "push", "origin", "main").returncode == 0


def test_a_new_branch_is_judged_on_the_commits_no_remote_branch_has(repo):
    _git(repo, "checkout", "-q", "-b", "topic")
    _commit(repo, "feat: what Zorblat built")
    pushed = _git(repo, "push", "origin", "topic")
    assert pushed.returncode != 0 and "names: Zorblat" in pushed.stderr
    assert _git(repo, "ls-remote", "origin", "refs/heads/topic").stdout == ""


def test_only_a_capitalised_whole_word_is_a_label():
    labels = frozenset({"Quexa", "Zorblat"})
    assert message_labels.labels_in("merge eng/parser-quexa-2; Zorblatish; QUEXA", labels) == []
    assert message_labels.labels_in("Quexa's review, then Zorblat and Quexa again", labels) == ["Quexa", "Zorblat"]


def test_the_labels_are_read_from_the_directory_text_one_per_persons_line():
    assert message_labels.labels_from_directory_text(DIRECTORY_TEXT) == frozenset({"Zorblat", "Quexa"})


def test_without_a_label_list_the_push_is_refused_as_unchecked(repo, monkeypatch):
    monkeypatch.delenv("BLACKBOX_TEAM_LABELS_FILE")
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))                                  # a port nothing listens on
    monkeypatch.setenv("FOREMAN_DAEMON_URL", f"http://127.0.0.1:{closed.getsockname()[1]}")
    try:
        _commit(repo, "fix: a plain message")
        checked = subprocess.run([sys.executable, str(SCRIPT), "--check", "origin/main..HEAD"], cwd=repo,
                                 capture_output=True, text=True, encoding="utf-8", check=False)
    finally:
        closed.close()
    assert checked.returncode == 2
    assert "not checked" in checked.stderr


def test_the_hook_runs_its_own_copy_so_a_branch_without_the_tool_still_pushes(repo):
    _git(repo, "checkout", "-q", "--orphan", "older")
    _git(repo, "rm", "-rq", "--cached", ".")
    for path in sorted(repo.rglob("*"), reverse=True):
        if ".git" not in path.parts and path.is_file():
            path.unlink()
    _commit(repo, "chore: a branch from before the tool")
    assert not (repo / "plugins").exists() or not any((repo / "plugins").rglob("*.py"))
    assert _git(repo, "push", "origin", "older").returncode == 0
    _commit(repo, "chore: and one for Zorblat")
    pushed = _git(repo, "push", "origin", "older")
    assert pushed.returncode != 0 and "names: Zorblat" in pushed.stderr


def test_installing_never_replaces_another_programs_hook(repo):
    hook = Path(_git(repo, "rev-parse", "--git-path", "hooks").stdout.strip())
    hook = (hook if hook.is_absolute() else repo / hook) / "pre-push"
    hook.write_text("#!/bin/sh\necho another program's hook\n", encoding="utf-8")
    installed = subprocess.run([sys.executable, str(SCRIPT), "--install-hook"], cwd=repo, capture_output=True, text=True,
                               encoding="utf-8", check=False)
    assert installed.returncode == 1
    assert "message_labels.py" in installed.stdout
    assert hook.read_text(encoding="utf-8") == "#!/bin/sh\necho another program's hook\n"
