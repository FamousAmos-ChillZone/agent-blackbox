"""An agent may not delete, move, replace or link the person's keychain files (the manager, 2026-12-14; DOM-007 N8.2).

The macOS engineer measured that the sandbox can not refuse deleting or replacing a keychain without breaking every
password save (the Security framework saves by renaming a sibling file ONTO the keychain), so the hooks are the layer
that can: they see the command. An agent's ``rm``, ``mv`` (onto or out of), ``cp``, ``ln``, ``ditto``, ``rsync``,
``unlink``, ``trash``, a Python ``os.remove`` / ``os.replace`` and a file tool's write or delete onto or of
``~/Library/Keychains/*`` are refused; the person's own saving tools (``security add-generic-password``, git's
keychain helper) name no path and act through Keychain Services, and reading the folder stays allowed.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config

KEYCHAIN = "~/Library/Keychains/login.keychain-db"


@pytest.fixture
def block_mode(tmp_path, monkeypatch):
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / ".hermes"), ("BLACKBOX_HOME", tmp_path / "bb")):
        monkeypatch.setenv(name, str(value))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    (tmp_path / "Library" / "Keychains").mkdir(parents=True)
    (tmp_path / "Library" / "Keychains" / "login.keychain-db").write_text("", encoding="utf-8")
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    return tmp_path


@pytest.mark.parametrize("command", [
    f"rm {KEYCHAIN}", "rm -rf ~/Library/Keychains", f"mv /tmp/x {KEYCHAIN}", f"mv {KEYCHAIN} /tmp/", f"cp /tmp/x {KEYCHAIN}",
    f"ln -sf /tmp/x {KEYCHAIN}", f"ditto /tmp/x {KEYCHAIN}", f"rsync -a /tmp/x {KEYCHAIN}", f"unlink {KEYCHAIN}", f"trash {KEYCHAIN}",
    'rm "$HOME/Library/Keychains/login.keychain-db"',
    f"python3 -c \"import os; os.remove(os.path.expanduser('{KEYCHAIN}'))\"",
    f"python3 -c \"import os; os.replace('/tmp/x', os.path.expanduser('{KEYCHAIN}'))\"",
])
def test_an_agents_change_to_a_keychain_file_is_refused(block_mode, command):
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block", command


@pytest.mark.parametrize(("tool", "args"), [("write_file", {"path": KEYCHAIN, "content": "x"}), ("delete_file", {"path": KEYCHAIN})])
def test_a_file_tools_write_or_delete_of_a_keychain_file_is_refused(block_mode, tool, args):
    assert guard.tool_call_verdict(tool, args)["decision"] == "block", tool


@pytest.mark.parametrize("command", ["security add-generic-password -a me -s svc -w pw", "ls ~/Library/Keychains",
                                     "security list-keychains", "git credential-osxkeychain store < creds.txt"])
def test_the_persons_saving_tools_and_looking_go_on(block_mode, command):   # control: agents stay functional
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] != "block", command
