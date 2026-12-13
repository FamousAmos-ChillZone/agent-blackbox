"""Device refusals of the macOS agent sandbox (entry): what an agent may not do to the machine's devices.

- :mod:`.hid`: synthetic and captured keyboard and mouse input (DOM-007 N1.16, N5.4).

Usage::

    from .devices import hid_lines
"""

from __future__ import annotations

from .hid import HID_SERVICES, HID_USER_CLIENT_PATTERN, hid_lines

__all__ = ["HID_SERVICES", "HID_USER_CLIENT_PATTERN", "hid_lines"]
