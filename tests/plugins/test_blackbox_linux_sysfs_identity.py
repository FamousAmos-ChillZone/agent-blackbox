"""The machine's hardware serial numbers in sysfs are hidden from every Linux agent (DOM-006 DN-2102).

An agent running as the person reads, from /sys, the serial numbers of USB devices, NVMe controllers,
SD and eMMC cards and disks' world-wide ids: world-readable, and together they name the machine. The
policy hides each one present by its real path below /sys/devices. /sys/firmware and the DMI folder
stay (review): their identifying parts are root-only already, and tools read the make and model.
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


def test_every_serial_file_found_is_in_the_never_list_and_the_firmware_folders_are_left(tmp_path, monkeypatch):
    """Review: /sys/firmware and the DMI folder stay (their identifying parts are root-only already,
    and tools read the rest); every serial file found is hidden after the never-list's mark."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import sysfs_identity

    found = ["/sys/devices/pci0000:00/0000:00:14.0/usb1/1-2/serial", "/sys/devices/virtual/block/x/wwid"]
    monkeypatch.setattr(sysfs_identity, "serial_files", lambda sys_root="/sys": found)
    never = _never(tmp_path)
    assert all(f"hide-file {path}" in never for path in found), never
    assert not any(line.startswith("hide-dir /sys/firmware") or "dmi/id" in line for line in never)


def test_serial_numbers_are_hidden_by_their_real_paths_and_nothing_else(tmp_path):
    from plugins.blackbox.shields.files.sandbox.platform.linux import sysfs_identity

    sys_root = tmp_path / "sys"
    usb = sys_root / "devices" / "pci0000:00" / "0000:00:14.0" / "usb1" / "1-2"
    nvme = sys_root / "devices" / "pci0000:00" / "0000:01:00.0" / "nvme" / "nvme0"
    mmc = sys_root / "devices" / "platform" / "mmc0" / "mmc0:0001"
    for device in (usb, nvme, mmc):
        device.mkdir(parents=True)
        (device / "serial").write_text("S3RIAL\n", encoding="utf-8")
        (device / "product").write_text("a product\n", encoding="utf-8")
    (mmc / "cid").write_text("0123\n", encoding="utf-8")
    (sys_root / "bus" / "mmc" / "devices").mkdir(parents=True)
    os.symlink(mmc, sys_root / "bus" / "mmc" / "devices" / "mmc0:0001")
    (sys_root / "bus" / "usb" / "devices").mkdir(parents=True)
    (sys_root / "class" / "nvme").mkdir(parents=True)
    os.symlink(usb, sys_root / "bus" / "usb" / "devices" / "1-2")
    os.symlink(nvme, sys_root / "class" / "nvme" / "nvme0")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "serial").write_text("x\n", encoding="utf-8")
    os.symlink(outside, sys_root / "bus" / "usb" / "devices" / "planted")   # a link out of /sys/devices: never named

    files = sysfs_identity.serial_files(str(sys_root))
    assert files == sorted([str(usb / "serial"), str(nvme / "serial"), str(mmc / "serial"), str(mmc / "cid")]), files
