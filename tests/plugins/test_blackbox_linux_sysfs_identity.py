"""The machine's identity in sysfs is hidden from every Linux agent (DOM-006 DN-2102, /sys reads).

An agent running as the person reads, from /sys: the firmware's tables (/sys/firmware: DMI, ACPI, EFI
variables), the machine's make, model and board (/sys/class/dmi/id, a link to
/sys/devices/virtual/dmi/id), and the serial numbers of the USB and NVMe devices plugged in (their
``serial`` attributes, world-readable). None is something a coding agent needs, and together they
name the machine. The policy hides the two folders and, by their REAL paths (the launcher never
follows a link), the serial files present when the policy is written.
"""

from __future__ import annotations

import os

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile


def _never(tmp_path) -> list[str]:
    home = tmp_path / "home"
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    places = build([], [], [str(home / ".hermes" / "blackbox")], str(home / ".hermes/blackbox/canary"))
    lines = profile.render(places, home=str(home), runtime="/run/user/1000").splitlines()
    return lines[lines.index(profile.NEVER_MARK):]


def test_the_firmware_tables_and_the_machines_make_and_model_are_hidden(tmp_path):
    never = _never(tmp_path)
    assert "hide-dir /sys/firmware" in never, never
    assert "hide-dir /sys/devices/virtual/dmi/id" in never, never


def test_serial_numbers_are_hidden_by_their_real_paths_and_nothing_else(tmp_path):
    from plugins.blackbox.shields.files.sandbox.platform.linux import sysfs_identity

    sys_root = tmp_path / "sys"
    usb = sys_root / "devices" / "pci0000:00" / "0000:00:14.0" / "usb1" / "1-2"
    nvme = sys_root / "devices" / "pci0000:00" / "0000:01:00.0" / "nvme" / "nvme0"
    for device in (usb, nvme):
        device.mkdir(parents=True)
        (device / "serial").write_text("S3RIAL\n", encoding="utf-8")
        (device / "product").write_text("a product\n", encoding="utf-8")
    (sys_root / "bus" / "usb" / "devices").mkdir(parents=True)
    (sys_root / "class" / "nvme").mkdir(parents=True)
    os.symlink(usb, sys_root / "bus" / "usb" / "devices" / "1-2")
    os.symlink(nvme, sys_root / "class" / "nvme" / "nvme0")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "serial").write_text("x\n", encoding="utf-8")
    os.symlink(outside, sys_root / "bus" / "usb" / "devices" / "planted")   # a link out of /sys/devices: never named

    files = sysfs_identity.serial_files(str(sys_root))
    assert files == sorted([str(usb / "serial"), str(nvme / "serial")]), files
