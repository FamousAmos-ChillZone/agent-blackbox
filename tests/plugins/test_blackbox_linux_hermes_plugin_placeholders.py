"""Hermes' plugin folders are closed on Linux even when they do not exist yet (security finding,
HIGH; the kernel list is persistence_places.hermes_plugins).

Hermes imports plugin code from ``<hermes>/plugins`` (and each profile's) outside any sandbox, in
Blackbox's process. The Linux launcher closes a place by mounting over it, which needs something to
cover: a MISSING plugins folder could be created from inside the sandbox and its plugin imported.
Blackbox makes each missing one empty first (an empty plugins folder loads nothing), and the policy
then closes it read-only.

Contracts: the root's, the profile in use's and every existing profile's plugins folder is made when
missing and recorded (the uninstall takes back the still-empty ones); the policy names each one
``ro``; nothing is made for a profile that does not exist.
"""

from __future__ import annotations

from plugins.blackbox.kernel import constants
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders, profile

RUNTIME = "/run/user/1000"


def test_every_missing_hermes_plugins_folder_is_made_empty_and_closed(tmp_path, monkeypatch):
    home = tmp_path / "home"
    root = home / ".hermes"
    (root / "profiles" / "work").mkdir(parents=True)
    (root / "profiles" / "play" / "plugins").mkdir(parents=True)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    monkeypatch.setattr(constants, "hermes_home", lambda: root / "profiles" / "work")
    places = build([], [], [], str(home / "canary"), is_folder=lambda _path: True)
    made = placeholders.ensure(places, str(home), tmp_path / "m.json")
    for folder in (root / "plugins", root / "profiles" / "work" / "plugins"):
        assert str(folder) in made and folder.is_dir() and not any(folder.iterdir()), folder
    assert not (root / "profiles" / "ghost").exists(), "no profile is made"
    gone = placeholders.remove(tmp_path / "m.json")
    assert str(root / "plugins") in gone and (root / "profiles" / "play" / "plugins").is_dir(), "the person's own stays"


def test_the_linux_policy_closes_the_hermes_plugins_folders(tmp_path, monkeypatch):
    from plugins.blackbox.kernel.persistence_places import hermes_plugins
    root = tmp_path / "home" / ".hermes"
    (root / "plugins").mkdir(parents=True)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    monkeypatch.setattr(constants, "hermes_home", lambda: root)
    places = build([], [], hermes_plugins.folders(), str(tmp_path / "canary"), is_folder=lambda _path: True,
                   no_write_globs=hermes_plugins.globs())
    lines = profile.render(places, home=str(tmp_path / "home"), runtime=RUNTIME).splitlines()
    assert f"ro {root}/plugins" in lines, lines
    assert any(line == f"ro-glob {root}/profiles/*/plugins" for line in lines), lines


def test_the_folders_above_a_plugins_folder_are_pinned_so_it_can_not_be_moved_aside(tmp_path, monkeypatch):
    """Reviewer: a bind mount moves with its parent, so `mv ~/.hermes/profiles/work aside` and a new
    plugins/ inside would escape. Every folder above a closed place is pinned (a mount of its own:
    a rename fails with EBUSY), as the sandbox builds its places (own_places.holders)."""
    from plugins.blackbox.kernel.persistence_places import hermes_plugins
    from plugins.blackbox.shields.files.sandbox import own_places
    home = tmp_path / "home"
    root = home / ".hermes"
    (root / "profiles" / "work" / "plugins").mkdir(parents=True)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    monkeypatch.setattr(constants, "hermes_home", lambda: root / "profiles" / "work")
    folders = hermes_plugins.folders()
    places = build([], [], folders, str(tmp_path / "canary"), is_folder=lambda _path: True, keep_in_place=own_places.holders(folders))
    lines = profile.render(places, home=str(home), runtime=RUNTIME).splitlines()
    for folder in (root / "profiles" / "work", root / "profiles", root):
        assert f"pin {folder}" in lines, (folder, [line for line in lines if line.startswith("pin")])
