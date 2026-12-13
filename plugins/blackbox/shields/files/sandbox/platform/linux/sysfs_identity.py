"""The machine's identity in sysfs, hidden from every Linux agent (DOM-006 DN-2102, /sys reads).

An agent running as the person reads from /sys what names the machine: the firmware's tables
(``/sys/firmware``: DMI, ACPI, EFI variables), the make, model and board (``/sys/class/dmi/id``,
a link to :data:`DMI_FOLDER`) and the serial numbers of the USB and NVMe devices plugged in (their
``serial`` attributes, world-readable). No coding agent needs them. The policy hides the two
folders, and each serial file present when the policy is written by its REAL path: the launcher
never follows a link, and every name under ``/sys/bus`` and ``/sys/class`` is one.

What stays readable, stated: the serial of a device plugged in after the policy was written (until
the next sync), network cards' MAC addresses (``ip link`` reads them over netlink anyway) and the
rest of /sys that tools need (CPU topology, PCI ids for GPU stacks).

Usage::

    sysfs_identity.hidden()   # [("hide-dir", "/sys/firmware"), …, ("hide-file", "<real path>/serial")]
"""

from __future__ import annotations

import glob
import os

#: The firmware's tables and the DMI folder (the real path behind /sys/class/dmi/id).
FIRMWARE_FOLDER, DMI_FOLDER = "/sys/firmware", "/sys/devices/virtual/dmi/id"
#: Where the devices whose ``serial`` attribute names them are listed (each entry a link into
#: /sys/devices): USB devices and NVMe controllers.
SERIAL_GLOBS = ("bus/usb/devices/*/serial", "class/nvme/*/serial")
#: The most serial files named (a machine has a handful; a bound keeps the policy small).
MAX_SERIAL_FILES = 128


def serial_files(sys_root: str = "/sys") -> list[str]:
    """The real paths of the serial attributes under *sys_root*/devices, sorted, at most
    :data:`MAX_SERIAL_FILES`. A name whose real path leaves *sys_root*/devices is never named."""
    devices = os.path.join(os.path.realpath(sys_root), "devices") + os.sep
    found = set()
    for pattern in SERIAL_GLOBS:
        for name in glob.glob(os.path.join(sys_root, pattern)):
            real = os.path.realpath(name)
            if real.startswith(devices) and os.path.isfile(real):
                found.add(real)
    return sorted(found)[:MAX_SERIAL_FILES]


def hidden(sys_root: str = "/sys") -> list[tuple[str, str]]:
    """The never-list's (directive, path) pairs: the two folders, then each serial file present
    (the profile escapes each path as it writes the line)."""
    return [("hide-dir", FIRMWARE_FOLDER), ("hide-dir", DMI_FOLDER)] + [("hide-file", path) for path in serial_files(sys_root)]


__all__ = ["DMI_FOLDER", "FIRMWARE_FOLDER", "MAX_SERIAL_FILES", "SERIAL_GLOBS", "hidden", "serial_files"]
