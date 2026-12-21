"""DEC-261 on Linux: shell startup files are open to agents by default, and the person may protect them (ask or block).

The Linux sandbox closes every startup place with ``startup-ro`` (and a placeholder for one that does not exist yet).
When ``Allowances.shell_startup_open`` says so (True only where ``shell-startup`` ALLOWS, the most specific scope winning), the shell's
own start files — zsh's, bash's, ``~/.profile``, fish's and the editors' (``persistence_places.is_shell_startup``, the
same set the hooks judge) — are left open: no ``startup-ro``, no placeholder, no must-close line. Every other startup
place stays closed, and so does every agent's hook settings file (self-protection: never offered as allowable).
Blackbox's own line in those files is protected by the hooks and the watch's restore, not by the sandbox (a file
inside it is either writable or not).

Lands after or with eng/everyday-ask-elias (the shell-startup permission is its catalogue's).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox.permissions.model import Allowances
from plugins.blackbox.shields.files.sandbox.platform.linux import closing, probe, profile

SHELL_FILES = (".bashrc", ".zshrc", ".profile", ".bash_profile")


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = Path(os.path.realpath(tmp_path)) / "home"
    home.mkdir()
    for name in (".bashrc", ".zshrc", ".profile"):   # .bash_profile does not exist: it would get a placeholder
        (home / name).write_text("# the person's\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    monkeypatch.setattr(probe, "probe", lambda *_args, **_kw: {"must_close": True, "placeholders": True})
    return home


def _lines(home: Path, is_open: bool, lifted: frozenset[str] = frozenset()) -> list[str]:
    places = sandbox.policy(ShieldMode(enabled=True))
    allowances = Allowances(lifted=lifted, shell_startup_open=is_open)
    return profile.render(places, "sha256:00", allowances, str(home), "/run/user/1000").splitlines()


def _naming(lines: list[str], path: str) -> list[str]:
    return [line for line in lines if line.endswith(f" {path}")]


def test_only_the_allowances_shell_startup_open_field_opens_them(home):
    """The engine's contract (eng/everyday-ask-elias 2494c63876): ``Allowances.shell_startup_open`` is True only where
    shell-startup ALLOWS. The permission's id among the lifted ones alone opens nothing."""
    lines = _lines(home, False, lifted=frozenset({"shell-startup"}))
    for name in SHELL_FILES:
        assert _naming(lines, str(home / name)), name


def test_shell_startup_files_are_closed_while_the_permission_is_not_let_through(home):
    lines = _lines(home, False)
    for name in SHELL_FILES:
        assert _naming(lines, str(home / name)), name


def test_shell_startup_files_are_open_when_the_permission_is_let_through(home):
    lines = _lines(home, True)
    for name in SHELL_FILES:
        assert _naming(lines, str(home / name)) == [], (name, _naming(lines, str(home / name)))


def test_every_other_startup_place_and_every_hook_settings_file_stays_closed(home):
    closed, opened = _lines(home, False), _lines(home, True)
    others = [line for line in closed if line.startswith(("startup-ro ", "startup-ro-glob "))
              and not any(line.endswith(f" {home / name}") for name in SHELL_FILES)]
    assert others, "the closed profile names other startup places"
    missing = [line for line in others if line not in opened and not closing.is_shell_startup(line.split(" ", 1)[1])]
    assert missing == [], missing
    hooks = str(home / ".claude" / "settings.json")
    assert _naming(opened, hooks) == _naming(closed, hooks) != []
