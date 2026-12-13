"""The machine's hardware serial numbers in sysfs, hidden from every Linux agent (DOM-006 DN-2102).

An agent running as the person reads, from /sys, the serial numbers of the devices in and plugged
into the machine: USB devices and NVMe controllers (their ``serial`` attribute), SD and eMMC cards
(``serial``, ``cid``) and disks' world-wide ids (``wwid``) — world-readable, and together they name
the machine. No coding agent needs them. Each one present when the policy is written is hidden by
its real path below /sys/devices (one line per file, whichever /sys/bus or /sys/class link led to it).

Deliberately NOT hidden (review): ``/sys/firmware`` and the DMI folder. On x86 their identifying
parts (DMI and ACPI tables, product and board serials, product_uuid) are already root-only, the
readable make and model are what ``systemd-detect-virt`` and hwloc read (a 0000 mask answers EACCES,
which they treat as an error, not "absent"), and on ARM ``/proc/device-tree`` lives in
/sys/firmware (Raspberry Pi and Jetson tools read it).

Still readable, stated: a device plugged in after the policy was written (until the next sync),
MAC addresses (netlink gives them anyway), ``/etc/machine-id`` and the rest of /sys tools need.

Usage::

    sysfs_identity.hidden()   # [("hide-file", "/sys/devices/…/serial"), …]
"""

from __future__ import annotations

import glob
import os

#: Where devices whose attributes name them are listed (each entry a link into /sys/devices).
SERIAL_GLOBS = ("bus/usb/devices/*/serial", "class/nvme/*/serial", "bus/mmc/devices/*/serial", "bus/mmc/devices/*/cid",
                "class/block/*/wwid", "class/block/*/device/wwid")
#: The most serial files named (a machine has a handful; a bound keeps the policy small).
MAX_SERIAL_FILES = 128


def serial_files(sys_root: str = "/sys") -> list[str]:
    """The real paths of the identifying attributes under *sys_root*/devices, sorted, at most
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
    """The never-list's (directive, path) pairs, one per file (the profile escapes each path)."""
    return [("hide-file", path) for path in serial_files(sys_root)]


__all__ = ["MAX_SERIAL_FILES", "SERIAL_GLOBS", "hidden", "serial_files"]
