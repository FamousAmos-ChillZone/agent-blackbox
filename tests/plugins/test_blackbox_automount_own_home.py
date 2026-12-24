"""A home inside macOS's automounted home map is still watched (review of BB-151, AM1, Medium).

BB-151 stopped the places' records from looking names up in the automounted map (``/home``: each lookup waits on
automountd, and nothing appears there unless root changes the map). But a person's own home can live in that map — a
network home at ``/home/<name>``, common in managed fleets — and the walk then stopped at it: every reading of their
own places (hook-switch files, Hermes profiles, startup files, key folders) was kept with no record and never noticed
a change. Now only names that are not the person's home (or on the way to it) are skipped.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.kernel import persistence_places
from plugins.blackbox.kernel.persistence_places import real_places


@pytest.fixture
def home_in_the_map(tmp_path, monkeypatch):
    """A stand-in automounted map (tmp/automap/) holding the person's home (tmp/automap/person)."""
    automap = tmp_path.resolve() / "automap"
    home = automap / "person"
    (home / ".hermes").mkdir(parents=True)
    monkeypatch.setattr(real_places, "AUTOMOUNTED", (str(automap) + os.sep,))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    return home


def test_a_file_made_in_a_home_inside_the_map_is_seen_on_the_next_check(home_in_the_map):
    seen = real_places.Consulted()
    switch = home_in_the_map / ".claude" / "settings.json"
    seen.folder(str(switch))   # the lookups on its way (as a hook-switch place is walked)
    assert seen.unchanged()
    switch.parent.mkdir()
    switch.write_text("{}", encoding="utf-8")
    assert not seen.unchanged(), "a hook-switch file made in the person's own home went unseen"


def test_a_folder_of_that_home_turned_into_a_link_moves_its_places(home_in_the_map, tmp_path):
    persistence_places.hook_places(str(home_in_the_map))
    elsewhere = tmp_path.resolve() / "dotfiles"
    (elsewhere / "autostart").mkdir(parents=True)
    os.symlink(elsewhere, home_in_the_map / ".config")
    assert str(elsewhere / "autostart") in persistence_places.hook_places(str(home_in_the_map)).starts


def test_another_name_in_the_map_is_still_never_looked_up(home_in_the_map):
    seen = real_places.Consulted()
    automap = home_in_the_map.parent
    seen.folder(str(automap / ".codex" / "config.toml"))
    assert not [path for _kind, path in seen.stamps if path.startswith(str(automap) + os.sep)]
