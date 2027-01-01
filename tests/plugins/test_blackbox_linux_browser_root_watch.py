"""A browser profile root created while that browser is not installed is reported (Linux; the
manager's approved design, residual of browser-profile-places 9e6b38da0e).

The sandbox closes every existing profile root to writes (BROWSER_PROFILE_PLACES), but a root that
does not exist when an agent starts can not be bound, and placeholders would create ~/.mozilla or
~/.config/google-chrome on machines without the browser. Instead, each sync looks: a root that
appears after the first look, while no matching browser is installed, was prepared before the
browser existed (an agent planting a profile with its extension for the person's first run). That is
one HIGH finding per root; with the browser installed, its own first run makes the root (no finding).
"""

from __future__ import annotations

import json
import pytest

from plugins.blackbox import audit
from plugins.blackbox.shields.files.sandbox.platform.linux import browser_roots


@pytest.fixture
def machine(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    installed: set[str] = set()
    monkeypatch.setattr(browser_roots, "_installed", lambda programs: any(program in installed for program in programs))
    return home, tmp_path / "state", installed


def _found() -> list[dict]:
    return [finding for finding in audit.read_findings(limit=50) if finding.get("identifier") == browser_roots.FINDING_ID]


def test_a_root_made_while_its_browser_is_not_installed_is_reported_once(machine):
    home, state, _installed = machine
    browser_roots.check(str(home), state)   # the first look: the baseline
    (home / ".mozilla" / "firefox").mkdir(parents=True)
    browser_roots.check(str(home), state)
    browser_roots.check(str(home), state)
    found = _found()
    assert len(found) == 1 and ".mozilla/firefox" in found[0]["evidence"], found


def test_a_root_the_installed_browser_makes_is_not_reported(machine):
    home, state, installed = machine
    browser_roots.check(str(home), state)
    installed.add("google-chrome")
    (home / ".config" / "google-chrome").mkdir(parents=True)
    browser_roots.check(str(home), state)
    assert not _found()


def test_roots_already_there_at_the_first_look_are_history(machine):
    home, state, _installed = machine
    (home / ".config" / "chromium").mkdir(parents=True)
    browser_roots.check(str(home), state)
    assert not _found()


def test_a_root_a_newer_release_added_to_the_list_is_history_at_its_first_look(machine):
    """The file an older release left names only the folders it saw: one the list has since gained was there before."""
    home, state, _installed = machine
    state.mkdir()
    (state / browser_roots.SEEN_FILE).write_text("[]", encoding="utf-8")   # 1.10.0's file: nothing seen
    (home / ".config" / "mozilla" / "firefox").mkdir(parents=True)
    browser_roots.check(str(home), state)
    assert not _found()
    (home / ".mozilla" / "firefox").mkdir(parents=True)   # and from then on a new one is reported as ever
    browser_roots.check(str(home), state)
    assert len(_found()) == 1


def test_an_older_release_still_reads_the_file(machine):
    """A rollback: 1.10.0 takes the file for a plain list of the folders seen."""
    home, state, _installed = machine
    root = home / ".config" / "mozilla" / "firefox"
    root.mkdir(parents=True)
    browser_roots.check(str(home), state)
    kept = json.loads((state / browser_roots.SEEN_FILE).read_text(encoding="utf-8"))
    assert str(root) in kept and all(isinstance(entry, str) for entry in kept)
    assert [entry for entry in kept if entry.startswith("/")] == [str(root)], "only a folder that is there reads as seen"


def test_a_fake_browser_in_the_persons_folders_does_not_count_as_installed(tmp_path, monkeypatch):
    """Review FIX FIRST on 70c13e9215: "installed" was any program of that name on PATH, so a one-line
    ~/.local/bin/firefox hid a new ~/.mozilla/firefox. Only a root-owned program in the system's own
    folders counts (every folder above it root's, none writable by others)."""
    fake = tmp_path / "home" / ".local" / "bin"
    fake.mkdir(parents=True)
    (fake / "firefox").write_text("#!/bin/sh\n", encoding="utf-8")
    (fake / "firefox").chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake}:/usr/bin:/bin")
    assert not browser_roots._installed(("firefox",), folders=(str(fake),)), "a program the person owns is not an installed browser"
    assert browser_roots._installed(("sh",), folders=("/bin", "/usr/bin")), "a root-owned system program counts"


def test_a_flatpak_browser_is_known_by_its_app_id(machine):
    """Review FIX FIRST on 1bd6c1b26f: Flatpak exports a browser under its app id
    (/var/lib/flatpak/exports/bin/org.mozilla.firefox), never as ``firefox``, so a Flatpak install's
    first run read as a profile made without its browser."""
    expected = {
        "~/.var/app/org.mozilla.firefox/.mozilla/firefox": ("org.mozilla.firefox",),
        "~/.var/app/org.mozilla.firefox/config/mozilla/firefox": ("org.mozilla.firefox",),
        "~/.var/app/com.google.Chrome/config/google-chrome": ("com.google.Chrome",),
        "~/.var/app/org.chromium.Chromium/config/chromium": ("org.chromium.Chromium",),
        "~/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser": ("com.brave.Browser",),
    }
    for root, programs in expected.items():
        assert browser_roots._programs("/home/me" + root[1:]) == programs, root
    for root in ("/home/me/.mozilla/firefox", "/home/me/.config/mozilla/firefox"):
        assert "firefox" in browser_roots._programs(root), "a distribution package keeps its program name"


def test_installed_reads_ownership_through_the_shared_root_owned_check(tmp_path, monkeypatch):
    """One ownership rule for the Linux sandbox (review FIX FIRST on 1bd6c1b26f): ``_installed`` asks
    ``kernel.root_owned.held_by_root``, the same check the opener uses."""
    asked: list[str] = []
    monkeypatch.setattr(browser_roots, "held_by_root", lambda path, **_: asked.append(path) or True)
    assert browser_roots._installed(("sh",), folders=("/bin", "/usr/bin"))
    assert asked and asked[0].endswith("/sh")
