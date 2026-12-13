"""What a sandboxed Linux agent can ask a privileged service for (LOOP-003 N14).

The system bus (polkit's no-password actions in an active session: udisks2 mounts, NetworkManager,
logind) and the person's systemd are hidden from every agent, and no-new-privileges stops setuid
helpers (sudo, pkexec, su); the helper's real-kernel suite proves both. This file covers the
privileged services reached by their OWN socket, not the bus: pcscd hands any local process the
person's smartcard or security key (a PIV key, an OpenPGP card), so it is hidden too. The agent's own
signing still goes through gpg-agent (its socket is kept; scdaemon runs outside).
"""

from __future__ import annotations

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile

RUNTIME = "/run/user/1000"


def test_every_agent_is_refused_the_smartcard_service_and_the_system_bus(tmp_path):
    places = build([], [], [], str(tmp_path / "canary"), is_folder=lambda _path: True)
    lines = profile.render(places, home=str(tmp_path / "home"), runtime=RUNTIME).splitlines()
    assert "hide-socket /run/pcscd/pcscd.comm" in lines, "the person's smartcard and security key"
    assert "hide-socket /run/snapd.socket" in lines, "snapd installs snaps as root for a logged-in caller"
    assert f"hide-file {tmp_path}/home/.snap/auth.json" in lines, "the person's snap store login"
    assert "hide-socket /run/dbus/system_bus_socket" in lines and "bus refuse" in lines
