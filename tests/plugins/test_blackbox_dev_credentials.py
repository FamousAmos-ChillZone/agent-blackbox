"""An agent reads the person's developer credentials that no list names (DOM-006 N8.9, L-S-37).

Every agent sandbox closes the home secrets in ``kernel.protected_defaults.SANDBOX_CLOSED_SECRETS``
(SSH private keys and ``~/.aws/credentials``), and the hooks refuse the protected paths. Neither names
the tokens most developer machines also hold: git's stored passwords, the GitHub CLI's token, the
package registries' upload tokens (PyPI, crates.io, RubyGems), HashiCorp Vault's token and Terraform
Cloud's. With any one an agent pushes code, publishes a package or reads a vault as the person.

Contract: (1) every sandbox policy closes each of these files whatever File Shield's list says, as it
closes ``~/.aws/credentials``; (2) each is in the default protected paths the hooks refuse a hooks-only
agent's read of, as ``~/.aws/credentials`` is. Red on the
land tip. Unit level; the policy is shared by the macOS and Linux sandboxes.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox

DEV_CREDENTIALS = (
    ".git-credentials",
    ".config/gh/hosts.yml",
    ".pypirc",
    ".cargo/credentials.toml",
    ".gem/credentials",
    ".vault-token",
    ".terraform.d/credentials.tfrc.json",
)


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    changes.reset()
    yield real
    changes.reset()


@pytest.mark.parametrize("name", [name for name in DEV_CREDENTIALS if name != ".config/gh/hosts.yml"])
def test_every_sandbox_closes_the_developer_credential(home, name):
    places = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    assert str(home / name) in places.denied_files, f"~/{name} is readable inside the agent sandbox"


@pytest.mark.parametrize("name", DEV_CREDENTIALS)
def test_the_hooks_protect_the_developer_credential_by_default(home, name):
    assert "~/.aws/credentials" in protected_defaults.default_protected_paths()      # the control: a named store
    assert f"~/{name}" in protected_defaults.default_protected_paths(), f"~/{name} is not protected by default"



# -- agents stay functional (Engine Lead, on Ivan's contract) ---------------------------------------------------
# gh reads hosts.yml to know it is signed in; with the keyring (gh's default) the file holds no token. It is
# closed in the sandbox only while it holds a plain-text token, and refused to an agent's own read always.


def _policy():
    return sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))


def test_ghs_hosts_file_is_closed_while_it_holds_a_plain_text_token(home):
    hosts = home / ".config" / "gh" / "hosts.yml"
    hosts.parent.mkdir(parents=True)
    hosts.write_text("github.com:\n    oauth_token: gho_example\n    user: someone\n", encoding="utf-8")
    assert str(hosts) in _policy().denied_files


def test_ghs_hosts_file_stays_readable_with_the_keyring(home):   # gh must read it to know it is signed in
    hosts = home / ".config" / "gh" / "hosts.yml"
    hosts.parent.mkdir(parents=True)
    hosts.write_text("github.com:\n    git_protocol: https\n    user: someone\n", encoding="utf-8")
    assert str(hosts) not in _policy().denied_files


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


@pytest.mark.parametrize("command", ["cat ~/.git-credentials", "cp ~/.pypirc /tmp/x", "strings ~/.vault-token"])
def test_an_agents_own_read_of_a_developer_token_is_refused(block_mode, command):
    from plugins.blackbox import guard
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block"


@pytest.mark.parametrize("command", ["git push origin main", "gh pr create --fill", "cargo build", "twine check dist/pkg-1.0.tar.gz"])
def test_the_tools_that_use_the_tokens_are_not_refused(block_mode, command):   # control: agents stay functional
    from plugins.blackbox import guard
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] != "block"
