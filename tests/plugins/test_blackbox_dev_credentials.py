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


@pytest.mark.parametrize("name", DEV_CREDENTIALS)
def test_every_sandbox_closes_the_developer_credential(home, name):
    places = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    assert str(home / name) in places.denied_files, f"~/{name} is readable inside the agent sandbox"


@pytest.mark.parametrize("name", DEV_CREDENTIALS)
def test_the_hooks_protect_the_developer_credential_by_default(home, name):
    assert "~/.aws/credentials" in protected_defaults.default_protected_paths()      # the control: a named store
    assert f"~/{name}" in protected_defaults.default_protected_paths(), f"~/{name} is not protected by default"
