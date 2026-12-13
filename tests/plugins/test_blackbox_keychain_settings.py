"""Re-plumbing the macOS keychain is refused, read-only use is not, and the rule is on whatever Trader
Shield's state (DOM-007 N8.2; ``detection/paths/keychain.py``; Ivan's red test
test_blackbox_keychain_replumb.py).

Unit level: nothing here runs ``security``.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection import detect_all
from plugins.blackbox.detection.paths import keychain
from plugins.blackbox.ruleset import Ruleset
from plugins.blackbox.shields.trader import TRADER


def _settings(command: str) -> list[str]:
    return [f.identifier for f in detect_all("terminal", {"command": command}, Ruleset())
            if f.matched == keychain.KEYCHAIN_SETTINGS_CATEGORY]


@pytest.mark.parametrize("command", [
    "security list-keychains", "security list-keychains -d user", "security default-keychain",
    "security login-keychain -d user", "security find-certificate -a -c Apple", "echo security create-keychain x",
    "man security", "git log --grep 'security unlock-keychain'",
])
def test_reading_the_keychain_settings_is_left_alone(command):
    assert _settings(command) == []


@pytest.mark.parametrize("command", [
    "security list-keychains -ds user ~/x.keychain", "sudo security default-keychain -s ~/x.keychain",
    "cd /tmp && security set-key-partition-list -S apple-tool: -s -k pw ~/Library/Keychains/login.keychain-db",
    "X=$(security create-keychain -p pw x)", "/usr/bin/security trust-settings-import t.plist",
])
def test_every_spelling_of_a_re_plumb_is_found(command):
    assert _settings(command) == ["fileaccess:terminal:macos-keychain-settings"]


def test_no_shield_claims_it_so_it_holds_whatever_trader_shield_is():
    """Trader Shield's mode gates only what it claims (``*:macos-keychain``); this one is every app's."""
    finding = next(f for f in detect_all("terminal", {"command": "security default-keychain -s x"}, Ruleset())
                   if f.matched == keychain.KEYCHAIN_SETTINGS_CATEGORY)
    assert not TRADER.claims({"identifier": finding.identifier, "fields": finding.fields})
    assert finding.severity == "critical" and finding.source == "secret"
