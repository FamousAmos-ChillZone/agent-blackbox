"""Blackbox's Linux systemd services make files private by default: UMask=0077 (LOOP-003 G19.3 /
G25.3, the Linux twin of macOS's Umask 077 LaunchAgents in test_blackbox_install_macos_umask.py).
Without it a service runs under systemd's 0022, so every file it makes without an explicit mode
(logs, the node's store, the dashboard's audit trail) is readable by every account on the machine.
The modes a program sets itself are their owners'; this is the floor beneath them. The root helper's
own unit is written by the helper (its Rust test in platform/linux/install.rs covers it).
"""

from __future__ import annotations

import re

import pytest

from tests.plugins.test_blackbox_installer_boot import _register_boot_service, _register_dashboard_as_a_user, _src

PRIVATE = "UMask=0077"


def test_the_node_service_runs_with_a_private_umask(tmp_path):
    _register_boot_service(tmp_path, "Linux")
    unit = (tmp_path / ".config" / "systemd" / "user" / "blackbox-dkg.service").read_text(encoding="utf-8")
    assert PRIVATE in unit.split("[Service]", 1)[1].split("[Install]", 1)[0]


@pytest.mark.live_system_guard_bypass   # systemctl is a stub that records its arguments
def test_the_dashboard_service_runs_with_a_private_umask(tmp_path):
    result, _calls = _register_dashboard_as_a_user(tmp_path)
    unit = (tmp_path / ".config" / "systemd" / "user" / "blackbox-dashboard.service").read_text(encoding="utf-8")
    assert PRIVATE in unit.split("[Service]", 1)[1].split("[Install]", 1)[0], result.stdout + result.stderr


def test_every_systemd_service_the_installer_writes_runs_with_a_private_umask():
    """Completeness within the scope it names (LES-207): every ``[Service]`` section in the
    installer, and every hardening block the store read front's unit takes (system and user)."""
    sections = [part.split("[Install]", 1)[0] for part in _src().split("[Service]")[1:]]
    assert len(sections) >= 7, "node, dashboard, read front, curator, curate watch, lab tunnel, key console"
    for section in sections:
        assert PRIVATE in section or "$hardening" in section, section[:300]
    blocks = re.findall(r'hardening="([^"]*)"', _src())
    assert len(blocks) >= 2, "the read front's system and user hardening"
    for block in blocks:
        assert PRIVATE in block, block
