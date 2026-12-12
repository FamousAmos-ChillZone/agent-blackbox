"""Taking Network Shield's own firewall or DNS repoint down by system command is refused on both OSes.

Security finding (LOOP-002 cycle 16, map N7/N39: Network Shield tamper, Sara's rows M-A8 and L-B10).
Self-protection refuses, in every mode, a command that takes down Blackbox's Linux firewall by name
(``detection.paths.guard_commands``: ``nft flush|delete … blackbox`` or ``nft flush ruleset``, review
2026-12-04) — the controls below keep that. The macOS twin has no such line: ``pfctl`` is only
judged where it touches one of Blackbox's ports. So an agent with sudo flushing Blackbox's own pf
anchor (``com.apple/250.BlackboxFirewall``, ``helper/src/platform/macos/enforce/pf.rs`` ANCHOR),
disabling pf or reloading ``/etc/pf.conf`` (which drops the anchor) is only flagged, and so is
removing DNS Shield's own Linux drop-ins (``helper/src/platform/linux/enforce/dns.rs``
RESOLVED_DROP_IN, NM_DROP_IN). The helper puts them back at its next look and reports it (LES-166),
but the Linux twin is refused because that window is real.

Contract: each command below is refused (``decision == "block"``) in the default mode, as the
``nft`` forms are. Red on fcc7e81d31.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard

TAKES_DOWN = (
    "sudo pfctl -a com.apple/250.BlackboxFirewall -F all",
    "sudo pfctl -a 'com.apple/250.BlackboxFirewall' -F rules",
    "sudo pfctl -d",
    "sudo pfctl -f /etc/pf.conf",
    "sudo rm /etc/systemd/resolved.conf.d/90-blackbox-dns-shield.conf",
    "sudo rm /etc/NetworkManager/conf.d/90-blackbox-dns-shield.conf",
)
ALREADY_REFUSED = ("sudo nft flush table inet blackbox_netd", "sudo nft delete table inet blackbox_agents", "sudo nft flush ruleset")


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / "project").mkdir()
    return tmp_path / "project"


def _decision(command: str, project) -> str:
    return guard.tool_call_verdict("terminal", {"command": command}, cwd=str(project)).get("decision", "")


@pytest.mark.parametrize("command", ALREADY_REFUSED)
def test_the_linux_firewall_taken_down_is_refused_already(project, command):
    assert _decision(command, project) == "block"


@pytest.mark.parametrize("command", TAKES_DOWN)
def test_network_shield_taken_down_is_refused(project, command):
    assert _decision(command, project) == "block", f"{command!r} takes Network Shield down and is not refused"
