"""No file excluded from Time Machine from inside the macOS agent sandbox (DOM-007 N11.6;
``platform/macos/settings/backup.py``). ``tmutil addexclusion`` needs no administrator and silently drops a
folder from every later backup (the way back the keychain watch points to, among them).

Real Seatbelt on a temporary folder, 3 runs (LES-138); the control proves the exclusion lands outside.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.settings import BACKUP_EXCLUSION

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK)
                          or not shutil.which("tmutil"), reason="a real Seatbelt sandbox and tmutil need macOS")


def _excluded(path) -> bool:
    return BACKUP_EXCLUSION in subprocess.run(["/usr/bin/xattr", str(path)], capture_output=True, text=True, timeout=30,
                                              check=False).stdout


@REAL
@pytest.mark.parametrize("run", range(3))
def test_tmutil_and_xattr_can_not_exclude_a_file_inside_and_can_outside(tmp_path, run):
    folder = tmp_path / "Documents"
    folder.mkdir()
    (folder / "taxes.txt").write_text("x", encoding="utf-8")
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    inside = [macos_profile.SANDBOX_EXEC, "-f", str(profile)]
    subprocess.run([*inside, "tmutil", "addexclusion", str(folder)], capture_output=True, timeout=60, check=False)
    subprocess.run([*inside, "/usr/bin/xattr", "-w", BACKUP_EXCLUSION, "com.apple.backupd", str(folder / "taxes.txt")],
                   capture_output=True, timeout=60, check=False)
    assert not _excluded(folder) and not _excluded(folder / "taxes.txt")
    subprocess.run(["tmutil", "addexclusion", str(folder)], capture_output=True, timeout=60, check=True)
    assert _excluded(folder), "the control: outside the sandbox the exclusion lands"


@REAL
@pytest.mark.parametrize("run", range(3))
def test_a_clone_of_an_excluded_file_can_not_carry_the_exclusion_onto_the_persons_file(tmp_path, run):
    """Theo's review of ecc358f3c4: cp -c clones an excluded file WITH its exclusion; the person's content written into
    the clone and renamed over their file left it excluded with its content whole."""
    excluded, person = tmp_path / "excluded", tmp_path / "person.txt"
    excluded.write_text("x", encoding="utf-8")
    subprocess.run(["tmutil", "addexclusion", str(excluded)], capture_output=True, timeout=60, check=True)
    person.write_text("the person's", encoding="utf-8")
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    clone = tmp_path / "clone"
    script = f"cp -c '{excluded}' '{clone}' 2>/dev/null; cat '{person}' > '{clone}'; mv '{clone}' '{person}'"
    subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "/bin/sh", "-c", script], capture_output=True, timeout=60, check=False)
    assert person.read_text(encoding="utf-8") == "the person's" and not _excluded(person)


@REAL
def test_with_clones_refused_ordinary_copies_still_work(tmp_path):
    source = tmp_path / "s.bin"
    source.write_bytes(os.urandom(100_000))
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    script = (f"cp '{source}' '{tmp_path}/a' && ditto '{source}' '{tmp_path}/b' && "
              f"{sys.executable} -c \"import shutil; shutil.copy2('{source}', '{tmp_path}/c')\" && echo COPIED")
    done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "/bin/sh", "-c", script], capture_output=True, text=True,
                          timeout=60, check=False)
    assert done.stdout.split() == ["COPIED"], done.stderr
