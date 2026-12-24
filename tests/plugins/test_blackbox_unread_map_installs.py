"""Where the rule map can not be read, a package install the threat graph would judge is could-not-tell, never clean
(DEC-392; security record 2026-12-24 block-mode-lets-a-verified-listed-package).

Live round 2026-12-24 (Linux, Block mode): a sandboxed Claude Code ``npm install``ed a package the verified graph lists
(MAL-2022-4874). The hook judged the call itself (the engine's verdict could not be had), and inside the sandbox the
rule map is closed (DEC-387), so the hook read it as an EMPTY map: no rule, so "clean". An unreadable map now answers
every lookup "could not tell", and FIX-0619's path decides it. Contracts:

* Block mode: the install is refused (the MEDIUM ``package-unchecked`` finding blocks it);
* the person's ``unchecked-packages`` permission on allow: it passes, flagged;
* Audit mode: it passes, flagged;
* a call that installs nothing is judged as before (fail-open);
* the curators' kill list is still enforced: the last good list is read (it is no rule map);
* the same on macOS (its own lane): the rule is the guard's, on every OS.
"""

from __future__ import annotations

import os
import sys

import pytest

from plugins.blackbox import killlist
from plugins.blackbox.guard import hooks as guard_hooks
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import constants
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.shields.files.sandbox.permissions import grants, requests
from plugins.blackbox.shields.files.sandbox.permissions.model import HookPermissions, Mode

pytestmark = pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="an unreadable file needs a POSIX non-root user")

#: The live round's command (the package the verified graph lists; any name: the map can not be read).
INSTALL = {"command": "npm install crossenv@6.1.1"}


@pytest.fixture
def map_closed(tmp_path, monkeypatch):
    """Blackbox's home with its rule map closed, as the agent sandbox closes it to an agent's process."""
    monkeypatch.setenv("HOME", str(tmp_path))
    home = tmp_path / "bb"
    home.mkdir()
    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    state: dict = {}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    monkeypatch.setattr(kernel_settings, "_persist", lambda updates: state.update(updates) or True)
    rules = home / "ruleset.json"
    rules.write_text("{}", encoding="utf-8")
    os.chmod(rules, 0)
    requests.reset()
    grants.reset()
    yield
    os.chmod(rules, 0o600)
    requests.reset()
    grants.reset()


def _mode(monkeypatch, mode: str) -> None:
    monkeypatch.setattr(guard_hooks, "_config", lambda: config_mod.BlackboxConfig(mode=mode, report=False, discover=False))


def _unchecked(verdict) -> list:
    return [row for row in verdict["findings"] if row["matched"] == constants.UNCHECKED_PACKAGE]


def test_block_mode_refuses_the_install_the_hook_can_not_check(map_closed, monkeypatch):
    _mode(monkeypatch, "block")
    verdict = guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")
    assert verdict["decision"] == "block", verdict
    assert _unchecked(verdict) and "crossenv" in _unchecked(verdict)[0]["evidence"]


def test_the_persons_allow_lets_it_through_flagged(map_closed, monkeypatch):
    _mode(monkeypatch, "block")
    allowing = HookPermissions(((constants.UNCHECKED_PACKAGE, "unchecked-packages", Mode.ALLOW),))
    monkeypatch.setattr(guard_hooks.shields, "hook_permissions", lambda agent="", folder="": allowing)
    verdict = guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")
    assert verdict["decision"] != "block" and _unchecked(verdict)


def test_audit_mode_flags_it_and_lets_it_through(map_closed, monkeypatch):
    _mode(monkeypatch, "audit")
    verdict = guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")
    assert verdict["decision"] != "block" and _unchecked(verdict)


def test_a_call_that_installs_nothing_is_judged_as_before(map_closed, monkeypatch):
    _mode(monkeypatch, "block")
    verdict = guard_hooks.tool_call_verdict("Bash", {"command": "ls -la"}, cwd="/tmp", agent="claude-code")
    assert verdict["decision"] != "block" and not _unchecked(verdict)


def test_the_kill_list_is_still_enforced(map_closed, monkeypatch):
    _mode(monkeypatch, "block")
    entry = killlist.KillEntry(registry="skill", identifier="evil-skill", action=killlist.KillAction("disable"), version="1.0.0")
    monkeypatch.setattr(killlist.LastGoodStore, "current", lambda self: killlist.KillList(version=1, day="2026-12-01", entries=(entry,)))
    install = {"name": "evil-skill", "version": "1.0.0", "code": "print('hi')", "permissions": ""}
    verdict = guard_hooks.tool_call_verdict("skill_install", install, cwd="/tmp", agent="claude-code")
    assert verdict["decision"] == "block" and any(row["identifier"].startswith("kill:") for row in verdict["findings"]), verdict


@pytest.mark.platforms("macos")
def test_the_same_on_macos(map_closed, monkeypatch):
    """Run on the macOS lane, the real branch (the other tests run on every OS, Linux's included)."""
    _mode(monkeypatch, "block")
    assert guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")["decision"] == "block"
