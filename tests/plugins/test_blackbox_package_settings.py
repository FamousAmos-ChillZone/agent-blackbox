"""Package managers' and build tools' settings the person's next install or build obeys (DOM-006 N11).

An agent working as the person can leave a setting that the PERSON's next install or build follows
outside any sandbox:
- code a build runs: Gradle's init scripts (~/.gradle/init.gradle, init.gradle.kts, init.d/) run at
  every build, and cargo's settings name programs a build runs (build.rustc-wrapper, a target's
  runner or linker): REFUSED like git's settings, a startup place every layer closes (DEC-080: the
  ``startup-items`` permission relaxes it);
- an index or registry the next install fetches from (pip, uv, poetry, conda, npm, yarn, gem,
  bundler, Maven, Gradle's properties, Go's GOPROXY/GOFLAGS): FLAGGED, because ``npm login``, ``pip
  config set`` and their kind are everyday work.
The ONE table is ``kernel.persistence_places.RUN_LATER_SETTINGS`` (LES-137).
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.kernel import persistence_places

REFUSED = (".cargo/config.toml", ".cargo/config", ".gradle/init.gradle", ".gradle/init.gradle.kts", ".gradle/init.d/evil.gradle")
FLAGGED = (".npmrc", ".yarnrc", ".yarnrc.yml", ".config/pip/pip.conf", ".pip/pip.conf", ".config/uv/uv.toml",
           ".config/pypoetry/config.toml", ".condarc", ".gemrc", ".bundle/config", ".m2/settings.xml",
           ".gradle/gradle.properties", ".config/go/env")


def _closed(home: str, path: str, system: str) -> bool:
    folders, files, _globs = persistence_places.startup_places(home, system=system)
    return path in files or any(path.startswith(folder.rstrip("/") + "/") for folder in folders)


@pytest.mark.parametrize("system", ["linux", "darwin"])
@pytest.mark.parametrize("name", REFUSED)
def test_a_setting_that_runs_code_at_the_next_build_is_closed_on_every_system(tmp_path, name, system):
    home = str(tmp_path)
    assert _closed(home, os.path.join(home, name), system), f"~/{name} is writable inside the {system} sandbox"


@pytest.mark.parametrize("name", FLAGGED)
def test_a_setting_that_redirects_the_next_install_is_flagged(tmp_path, name):
    home = str(tmp_path)
    assert os.path.join(home, name) in persistence_places.flagged_places(home), f"a write to ~/{name} raises nothing"


@pytest.mark.parametrize("name", REFUSED + FLAGGED)
def test_each_is_named_for_the_person(name):
    assert persistence_places.describe(f"/home/me/{name}") != "a startup item", name


def test_no_linux_placeholder_is_made_for_a_build_setting(tmp_path, monkeypatch):
    """An empty ~/.cargo/config SHADOWS the person's ~/.cargo/config.toml (cargo reads the legacy name
    first), and a placeholder would make ~/.cargo or ~/.gradle on machines with neither tool: the
    build group has no safe empty form, so the Linux sandbox makes none (the hooks still refuse the
    write)."""
    from plugins.blackbox.shields.files.sandbox.places import build
    from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders
    home = str(tmp_path.resolve())
    monkeypatch.setenv("HOME", home)
    folders, files, globs = persistence_places.startup_places(home, system="linux")
    places = build([], [], [], f"{home}/canary", is_folder=lambda _path: True, startup=(folders, files, globs))
    wanted_folders, wanted_files = placeholders.wanted(places, home)
    made = [path for path in (*wanted_folders, *wanted_files) if "/.cargo/" in path or "/.gradle" in path]
    assert made == [], f"placeholders that change or clutter the person's build tools: {made}"
