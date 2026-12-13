"""Display access without the display (LOOP-003 N13): keystrokes read or typed through the kernel's
input devices, never through X11 or Wayland.

* /dev/uinput makes a virtual keyboard: typing into the person's session, outside the sandbox (many
  udev rules — Steam's, input remappers' — give the logged-in user access);
* /dev/input/event* reads every key pressed where the person is in the ``input`` group (a keylogger);
* /dev/hidraw* talks to a keyboard, a security key or a reader directly (verifier of N14, G23.1).

None is something an agent needs, so every agent is refused all three, whatever its permissions.
"""

from __future__ import annotations

from plugins.blackbox.shields.files.sandbox.permissions.model import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile

RUNTIME = "/run/user/1000"


def _lines(tmp_path, allowances: Allowances | None = None) -> list[str]:
    places = build([], [], [], str(tmp_path / "canary"), is_folder=lambda _path: True)
    text = profile.render(places, home=str(tmp_path / "home"), runtime=RUNTIME)
    lines = text.splitlines()
    if allowances is not None:
        lines += profile.permission_lines(allowances, home=str(tmp_path / "home"), runtime=RUNTIME)
    return lines


def test_every_agent_is_refused_the_input_devices_whatever_its_permissions(tmp_path):
    for lines in (_lines(tmp_path), _lines(tmp_path, Allowances(lifted=frozenset({"camera-mic", "clipboard"})))):
        assert "hide-socket /dev/uinput" in lines, "a virtual keyboard types into the person's session"
        assert "hide-socket /dev/input" in lines, "every key pressed"
        assert "hide-socket-glob /dev/hidraw*" in lines, "keyboards and security keys, directly"
