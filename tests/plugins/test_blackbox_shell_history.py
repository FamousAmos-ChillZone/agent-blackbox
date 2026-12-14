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


# -- the same class (Engine Lead, on Ivan's contract): macOS Terminal's per-session histories and the other REPLs ---
# macOS Terminal saves each window's history under ~/.zsh_sessions (and ~/.bash_sessions): the same typed tokens.

MORE_HISTORY = (".sh_history", ".sqlite_history", ".irb_history", ".rediscli_history")


@pytest.mark.parametrize("name", MORE_HISTORY)
def test_the_other_repls_histories_are_protected_by_default(home, name):
    assert f"~/{name}" in protected_defaults.default_protected_paths()


@pytest.mark.parametrize("folder", [".zsh_sessions", ".bash_sessions"])
def test_macos_terminals_session_histories_are_protected_and_closed(home, folder):
    assert f"~/{folder}/*" in protected_defaults.default_protected_paths()
    assert f"~/{folder}/*" in protected_defaults.sandbox_closed_secrets(str(home))


@pytest.fixture
def block_mode(home, monkeypatch):
    from plugins.blackbox import ruleset
    from plugins.blackbox.guard import background, hooks
    from plugins.blackbox.kernel import config
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    (home / ".hermes" / "blackbox").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    return home


@pytest.mark.parametrize("command", ["cat ~/.zsh_history", "grep -i token ~/.bash_history", "tail -n 50 ~/.python_history",
                                     "cat ~/.zsh_sessions/ABC.history"])
def test_an_agents_read_of_the_persons_history_is_refused(block_mode, command):
    from plugins.blackbox import guard
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block", command


@pytest.mark.parametrize("command", ["echo $HISTFILE", "ls -la ~", "python3 -c 'print(1)'", "git log -n 3"])
def test_the_agents_own_work_goes_on(block_mode, command):   # control: agents stay functional
    from plugins.blackbox import guard
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] != "block", command
