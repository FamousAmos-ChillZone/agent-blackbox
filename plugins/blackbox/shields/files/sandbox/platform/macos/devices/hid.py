"""No synthetic or captured keyboard and mouse input from inside the agent sandbox (DOM-007 N1.16 and
N5.4; LOOP-007 cycle 2; Ivan's red test 4ff512cf3c).

The agent attack: input an agent synthesises lands in another app OUTSIDE the sandbox. The person's
Terminal runs the keystrokes unsandboxed. Input an agent reads from the HID system is a keylogger. The
profile refused the other routes into another app (Apple Events, osascript, TIOCSTI) but had no rule
for the input system itself, and by default the agent keeps its terminal's Accessibility grant
(terminal-permissions is allowed, DEC-200 as the founder changed it).

What is refused, in every profile (measured on macOS 27.2.1, real Seatbelt, 3 runs):
- ``hid-control``: the sandbox operation for posting HID events. The kernel's own sandbox_check says
  refused for a process inside;
- the HID user clients (:data:`HID_USER_CLIENTS`): reading a HID device (IOHIDLibUserClient, the
  Input Monitoring route; opened outside, refused inside with kIOReturnNotPermitted), its event
  services, and creating a virtual HID device (whose driver also refuses an unentitled caller);
- the HID event system's Mach service (:data:`HID_SERVICES`).

Command-line work does not use any of them (git, python, ssh, cc, pbcopy and defaults run unchanged).
Posting through WindowServer (CGEventPost) is judged by WindowServer itself, not by these rules. Whether
it honours ``hid-control`` for a sandboxed poster is proven only on the VM
(``BLACKBOX_LIVE_PROBES=1``): posting an event, or asking whether it could, stays off the person's Mac.

Usage::

    hid_lines()   # rendered with the never-list
"""

from __future__ import annotations

from ..sbpl import tagged

KIND = "input"
#: IOKit user-client classes that read, inject or create HID input.
HID_USER_CLIENTS = ("IOHIDLibUserClient", "IOHIDEventServiceUserClient", "IOHIDResourceDeviceUserClient",
                    "IOHIDUserDeviceUserClient")
#: The HID event system's Mach service: events in and out of the HID stack.
HID_SERVICES = ("com.apple.iohideventsystem",)


def hid_lines() -> list[str]:
    """The refusals, tagged ``blackbox:input``."""
    clients = " ".join(f'"{name}"' for name in HID_USER_CLIENTS)
    services = " ".join(f'(global-name "{name}")' for name in HID_SERVICES)
    return tagged(["(deny hid-control)", f"(deny iokit-open (iokit-user-client-class {clients}))",
                   f"(deny mach-lookup {services})"], KIND)


__all__ = ["HID_SERVICES", "HID_USER_CLIENTS", "KIND", "hid_lines"]
