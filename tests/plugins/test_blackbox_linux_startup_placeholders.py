"""The startup files an agent could plant are closed even when missing (security finding, HIGH).

A sandboxed agent could create a missing ``~/.profile``, ``~/.bash_profile``, ``~/.ssh/rc`` or
``~/.config/fish/config.fish``, and it ran outside the sandbox at the person's next login: the
launcher closes only a place that exists. Blackbox now makes each missing one first: empty where an
empty file changes nothing, else with a fixed content that does exactly what the file's absence does.

Contracts:
* every one of those files gets a placeholder; the shell's own reading stays the same (a real
  ``bash -l`` still reads ``~/.profile`` through the ``.bash_profile`` placeholder);
* an uninstall removes a placeholder still holding exactly what Blackbox wrote, and keeps one the
  person changed.
"""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders

PLANTABLE = (".profile", ".bash_profile", ".bash_login", ".ssh/rc", ".config/fish/config.fish")


def _places(home):
    return build([], [], [], str(home / "canary"), is_folder=lambda _path: True,
                 startup=([], [str(home / name) for name in PLANTABLE], []))


def test_every_plantable_startup_file_gets_a_placeholder_and_an_uninstall_takes_back_only_untouched_ones(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    manifest = tmp_path / placeholders.MANIFEST
    made = placeholders.ensure(_places(home), str(home), manifest)
    for name in PLANTABLE:
        path = home / name
        assert str(path) in made and path.is_file(), name
        assert path.read_text(encoding="utf-8") == placeholders.EQUIVALENT_FILES.get(name, ""), name
    assert oct((home / ".ssh").stat().st_mode & 0o777) == "0o700"
    (home / ".profile").write_text("export EDITOR=vim\n", encoding="utf-8")
    (home / ".bash_login").write_text(placeholders.EQUIVALENT_FILES[".bash_login"] + "echo mine\n", encoding="utf-8")
    gone = placeholders.remove(manifest)
    assert (home / ".profile").exists() and (home / ".bash_login").exists(), "the person's changes stay"
    for name in (".bash_profile", ".ssh/rc", ".config/fish/config.fish"):
        assert str(home / name) in gone and not (home / name).exists(), name


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_a_login_shell_reads_profile_through_the_placeholders_as_it_does_without_them(tmp_path):
    def login(home):
        return subprocess.run([shutil.which("bash"), "-lc", "echo ${MARK:-unset}"], capture_output=True, text=True, timeout=30,
                              env={"HOME": str(home), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}, check=False).stdout.strip()
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / ".profile").write_text("export MARK=profile-read\n", encoding="utf-8")
    assert login(plain) == "profile-read", "the control: bash -l reads .profile when there is no .bash_profile"
    held = tmp_path / "held"
    held.mkdir()
    (held / ".profile").write_text("export MARK=profile-read\n", encoding="utf-8")
    placeholders.ensure(_places(held), str(held), tmp_path / "m.json")
    assert (held / ".bash_profile").exists() and (held / ".bash_login").exists()
    assert login(held) == "profile-read", "through the placeholders, exactly as without them"
