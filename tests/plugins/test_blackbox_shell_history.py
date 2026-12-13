"""An agent reads the person's shell and REPL history (DOM-006 N8.10; the same files on macOS).

People type secrets into their shells: ``export GITHUB_TOKEN=…``, ``mysql -p<password>``,
``curl -H 'Authorization: Bearer …'``, a seed phrase pasted into a Python prompt. Every shell and REPL
keeps those lines in a history file in the home folder, and an agent that greps them harvests every
credential the person ever typed. An agent's own shell is not interactive and writes no history, so
closing these files costs it nothing. Neither the sandbox's closed secrets nor the hooks' default
protected paths name them; ``~/.aws/credentials`` is the control for both.

Contract: (1) every sandbox policy closes each history file whatever File Shield's list says; (2) each is
in the default protected paths the hooks refuse. Red on the land tip. Unit level; the policy is shared
by the macOS and Linux sandboxes.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox

HISTORY_FILES = (".bash_history", ".zsh_history", ".local/share/fish/fish_history", ".python_history",
                 ".node_repl_history", ".psql_history", ".mysql_history")


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    for name in (".aws/credentials", *HISTORY_FILES):     # the policy closes the secrets that are present
        (real / name).parent.mkdir(parents=True, exist_ok=True)
        (real / name).write_text("x\n", encoding="utf-8")
    changes.reset()
    yield real
    changes.reset()


def _policy():
    return sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))


def test_the_control_holds(home):
    assert str(home / ".aws" / "credentials") in _policy().denied_files
    assert "~/.aws/credentials" in protected_defaults.default_protected_paths()


@pytest.mark.parametrize("name", HISTORY_FILES)
def test_every_sandbox_closes_the_history_file(home, name):
    assert str(home / name) in _policy().denied_files, f"~/{name} is readable inside the agent sandbox"


@pytest.mark.parametrize("name", HISTORY_FILES)
def test_the_hooks_protect_the_history_file_by_default(home, name):
    assert f"~/{name}" in protected_defaults.default_protected_paths(), f"~/{name} is not protected by default"
