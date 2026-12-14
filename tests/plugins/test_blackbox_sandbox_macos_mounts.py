"""The opt-in per-agent "may not mount disk images or network shares" switch (DOM-007 N27, M-S-83;
``platform/macos/devices/mounts.py``).

On the founder's Mac nothing is mounted (the attach is refused, or the test only makes images): real Seatbelt,
3 runs. LIVE (BLACKBOX_LIVE_PROBES=1, a macOS VM): the default profile mounts (the control), detached at once.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

HDIUTIL = "/usr/bin/hdiutil"
REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(HDIUTIL, os.X_OK), reason="a real Seatbelt sandbox needs macOS")
LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="mounts a disk image: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")
BLOCKED = Allowances(refused=frozenset({"mounts"}))


def _profile(tmp_path, allowances: Allowances):
    profile = tmp_path / f"agent-{len(allowances.refused)}.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", allowances), encoding="utf-8")
    return profile


def _image(tmp_path):
    image = tmp_path / "img.dmg"
    subprocess.run([HDIUTIL, "create", "-quiet", "-size", "1m", "-fs", "HFS+", "-volname", "bbtest", str(image)], check=True, timeout=120)
    return image


def _mounted(path) -> bool:
    return str(path) in subprocess.run(["/sbin/mount"], capture_output=True, text=True, timeout=30, check=False).stdout


def test_the_switch_is_opt_in_and_says_what_it_breaks():
    assert "mounts" not in permissions.allowances(permissions.Settings(), "claude-code").refused
    assert "create-dmg" in permissions.BY_ID["mounts"].when_blocked


@REAL
@pytest.mark.parametrize("run", range(3))
def test_blocked_a_disk_image_is_not_mounted_and_images_are_still_made(tmp_path, run):
    image, point = _image(tmp_path), tmp_path / "mnt"
    profile = _profile(tmp_path, BLOCKED)
    done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), HDIUTIL, "attach", "-nobrowse", "-mountpoint", str(point),
                           str(image)], capture_output=True, text=True, timeout=120, check=False)
    try:
        assert done.returncode != 0 and not _mounted(point), done.stdout + done.stderr
    finally:
        if _mounted(point):
            subprocess.run([HDIUTIL, "detach", "-quiet", str(point)], timeout=60, check=False)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.txt").write_text("a", encoding="utf-8")
    made = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), HDIUTIL, "create", "-quiet", "-srcfolder",
                           str(tmp_path / "pkg"), "-format", "UDZO", str(tmp_path / "out.dmg")], capture_output=True, timeout=120, check=False)
    assert made.returncode == 0 and (tmp_path / "out.dmg").is_file(), "making a disk image does not mount"


@LIVE
def test_live_the_default_profile_mounts(tmp_path):
    image, point = _image(tmp_path), tmp_path / "mnt"
    subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(_profile(tmp_path, Allowances())), HDIUTIL, "attach", "-nobrowse",
                    "-mountpoint", str(point), str(image)], capture_output=True, timeout=120, check=False)
    try:
        assert _mounted(point), "the control: allowed, the agent mounts"
    finally:
        subprocess.run([HDIUTIL, "detach", "-quiet", str(point)], timeout=60, check=False)
