"""The guard's place readings are kept with no time window: a place that appears is matched at once,
and one action reads one snapshot (BB-147).

``detection.paths.guard_places.Kept`` kept each reading (the places, the real files a wildcard place
stands for, one matching expression) for 5 s. A place that appeared inside that window (a folder
turned into a link to elsewhere, a new Hermes profile) was matched by its new real spelling only
after the window ran out, so a write there in those seconds went unjudged. Now every reading built
from the persistence places keeps the stamps of what it read (``kernel.persistence_places.real_places``)
and is checked once per action.
"""

from __future__ import annotations

import os
import statistics
import time

import pytest

from plugins.blackbox.detection.paths import guard_places

#: A whole action's worth of word checks inside one judgement, the reading checked once: far under this (CPU seconds).
ONE_ACTION_SECONDS = 0.05
#: How many times the action is read; the median counts. WHY CPU time and a median: one wall-clock reading on a loaded
#: bench read 52.7 ms for an action that takes about 10 ms alone, while a reading kept with no record (the 82 ms
#: judgement BB-151 fixed) is over the bound on every repeat, so the median keeps the bound and drops the load.
REPEATS = 5


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve() / "home"
    (real / ".hermes").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME"):
        monkeypatch.delenv(name, raising=False)
    return real


def _reaches(scope: str, path) -> bool:
    with guard_places.judging(scope):
        return guard_places.reaches(str(path))


def test_a_folder_turned_into_a_link_is_matched_by_its_new_real_spelling_at_once(home, tmp_path):
    elsewhere = tmp_path.resolve() / "dotfiles"
    target = elsewhere / "autostart" / "start.desktop"
    assert not _reaches(guard_places.STARTS, target)
    target.parent.mkdir(parents=True)
    os.symlink(elsewhere, home / ".config")
    assert _reaches(guard_places.STARTS, target)   # no wait for a keep to run out


def test_a_new_hermes_profile_is_guarded_at_once(home):
    profile = home / ".hermes" / "profiles" / "work"
    assert not _reaches(guard_places.STARTS, profile)
    (profile / "plugins").mkdir(parents=True)
    assert _reaches(guard_places.STARTS, profile)   # a folder that holds the new plugin folder


def test_one_actions_word_checks_read_one_snapshot_cheaply(home):
    words = [str(home / "project" / f"file-{n}.txt") for n in range(200)]
    _reaches(guard_places.STARTS, words[0])
    took = []
    for _ in range(REPEATS):
        started = time.process_time()
        with guard_places.judging(guard_places.STARTS):
            assert not any(guard_places.reaches(word) for word in words)
        took.append(time.process_time() - started)
    assert statistics.median(took) < ONE_ACTION_SECONDS, f"{statistics.median(took) * 1000:.1f} ms (CPU) for 200 words: {took}"
