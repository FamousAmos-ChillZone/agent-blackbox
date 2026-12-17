"""A broken plugin never blocks an update, and a plugin marked to be kept is never dropped (FIX-1013).

Whoever can edit a plugin's file could otherwise freeze every later security update. Real
``pm.install.sync_venv``, real uv, a local index, temp homes.
"""
from __future__ import annotations

import json
import shutil

import hermes_yaml as yaml
import pytest

from pm.environment import PythonEnvironment
from pm.package import InstallError
from tests.pm import _fixtures
from tests.pm._plugin_index import Install

pytest_plugins = ["tests.pm._plugin_index"]  # the `installed` fixture
pytestmark = pytest.mark.skipif(shutil.which("uv") is None, reason="uv not on PATH")


def _unbuildable(install: Install, name: str) -> None:
    """A plugin whose own package's build backend always fails."""
    broken = install.home / "sidecars" / "broken-lib"
    broken.mkdir(parents=True, exist_ok=True)
    (broken / "pyproject.toml").write_text(
        '[project]\nname="broken-lib"\ndynamic=["version"]\n'
        '[build-system]\nrequires=[]\nbuild-backend="backend"\nbackend-path=["."]\n', encoding="utf-8")
    (broken / "backend.py").write_text(
        "def get_requires_for_build_wheel(config=None): return []\n"
        "def prepare_metadata_for_build_wheel(directory, config=None): raise SystemExit('no build')\n"
        "def build_wheel(directory, config=None, metadata=None): raise SystemExit('no build')\n", encoding="utf-8")
    manifest = install.plugin(name, "broken-lib") / "pyproject.toml"
    manifest.write_text(manifest.read_text(encoding="utf-8")
                        + f'[tool.uv.sources]\nbroken-lib = {{ path = {json.dumps(broken.as_posix())} }}\n', encoding="utf-8")


def _unreadable(install: Install, name: str) -> None:
    (install.plugin(name) / "pyproject.toml").write_text("[project\n", encoding="utf-8")


_BREAKS = {
    "missing version": lambda install, name: install.plugin(name, "guard-dep==9.9"),
    "missing package": lambda install, name: install.plugin(name, "no-such-package"),
    "broken build": _unbuildable,
    "unreadable": _unreadable,
    "conflict": lambda install, name: install.plugin(name, "guard-dep==2.0"),
}


@pytest.mark.parametrize("how", list(_BREAKS))
def test_core_and_the_kept_plugin_update_without_the_broken_one(installed, capsys, how):
    """The broken plugin comes first in config order, so it has to make way for the kept one."""
    installed.ship("guard")
    _BREAKS[how](installed, "rival")
    installed.enable("rival", "guard")
    before = installed.state()
    installed.core_moves()

    installed.update()

    assert installed.state()[2] != before[2] and installed.environment_has("guard_dep")
    plugins = installed.plugins()
    assert plugins["enabled"] == ["guard"] and plugins["disabled"] == ["rival"]
    said = capsys.readouterr().err
    assert "Disabled plugin 'rival'" in said and "hermes plugins enable rival" in said

    # Still broken: the next update goes through too. Mended: it comes back by itself.
    installed.core_moves()
    installed.update()
    assert installed.plugins()["disabled"] == ["rival"]
    installed.plugin("rival", "guard-dep>=1")
    installed.core_moves()
    installed.update()
    assert installed.plugins()["enabled"] == ["guard", "rival"] and not installed.plugins().get("disabled")


def test_a_missing_version_that_is_published_later_brings_the_plugin_back(installed):
    """Nothing about core or the plugin changed, only the index: the next update still tries it."""
    installed.plugin("late", "late-dep==1.0")
    installed.enable("guard", "late")
    installed.core_moves()
    installed.update()
    assert installed.plugins()["disabled"] == ["late"]
    _fixtures._wheel(installed.index.root, "late_dep", "1.0")
    installed.update()
    assert installed.plugins()["enabled"] == ["guard", "late"]


@pytest.mark.parametrize("how", ["missing version", "broken build", "unreadable"])
def test_a_kept_plugin_that_cannot_be_built_fails_the_update(installed, how):
    installed.ship("guard")
    installed.plugin("other")
    installed.enable("guard", "other")
    installed.update()
    before = installed.state()
    installed.core_moves()
    _BREAKS[how](installed, "guard")
    with pytest.raises(InstallError, match="guard"):
        installed.update()
    assert installed.state() == before and installed.plugins()["enabled"] == ["guard", "other"]


def test_only_the_shipped_plugin_can_carry_the_mark(installed):
    """A plugin that marks itself is not kept: its file is what someone would edit to freeze updates."""
    rival = installed.plugin("rival", "guard-dep==9.9")
    (rival / "plugin.yaml").write_text("name: rival\nkeep_on_update: true\n", encoding="utf-8")
    installed.enable("guard", "rival")
    installed.core_moves()
    installed.update()
    assert installed.plugins()["disabled"] == ["rival"]


def test_a_kept_plugin_an_older_update_turned_off_is_put_back_before_the_others(installed):
    installed.ship("guard")
    installed.plugin("rival", "guard-dep==2.0")
    installed.config.write_text(yaml.safe_dump({"plugins": {
        "enabled": ["rival"], "disabled": ["guard"],
        "disabled_by_update": {"guard": {"enabled": True, "reason": "x"}}}}), encoding="utf-8")
    installed.core_moves()
    installed.update()
    assert installed.plugins()["enabled"] == ["guard"] and installed.plugins()["disabled"] == ["rival"]


@pytest.mark.parametrize("mode", ["500", "hang"])
def test_one_plugin_whose_download_fails_is_left_out_but_stays_enabled(installed, capsys, mode):
    """The index answers for everything else, so this is that plugin's own source and not the network.
    It must not hold core back, and a failed download never turns a plugin off."""
    from pm.install import venv_is_current

    installed.ship("guard")
    _fixtures._wheel(installed.index.root, "far_dep", "1.0")
    installed.plugin("far", "far-dep==1.0")
    installed.enable("far", "guard")
    before = installed.state()
    installed.core_moves()
    installed.index.mode, installed.index.only = mode, "far-dep"

    installed.update()

    assert installed.state()[2] != before[2] and installed.environment_has("guard_dep")
    assert installed.plugins() == {"enabled": ["far", "guard"]}, "its config is untouched"
    said = capsys.readouterr().err
    assert "Left plugin 'far'" in said and "stays enabled" in said
    assert venv_is_current(project_root=installed.core) is True, "a launch must not build it again and again"

    installed.index.mode = "ok"
    installed.index.release.set()
    installed.update()
    assert installed.environment_has("far_dep") and venv_is_current(project_root=installed.core) is True
    assert "far" not in capsys.readouterr().err


@pytest.mark.parametrize("mode", ["500", "404", "sign-in page"])
def test_a_dead_network_turns_nothing_off_even_when_core_is_cached(installed, mode):
    """Core builds from the cache, so only the index itself can show that the network is the cause."""
    installed.plugin("new", "guard-dep>=2")
    before_config = installed.config.read_bytes()
    installed.core_moves(keep_cache=True)
    installed.enable("new")
    installed.index.mode = mode
    before = installed.state()
    with pytest.raises(InstallError, match="turned no plugin off"):
        installed.update()
    assert installed.state() == before and installed.config.read_bytes() != before_config


def test_an_unreadable_plugin_that_is_already_off_does_not_block(installed):
    (installed.plugin("gone") / "pyproject.toml").write_text("[project\n", encoding="utf-8")
    installed.config.write_text(yaml.safe_dump({"plugins": {
        "enabled": ["guard"], "disabled": ["gone"],
        "disabled_by_update": {"gone": {"enabled": True, "reason": "x"}}}}), encoding="utf-8")
    before = installed.state()
    installed.core_moves()
    installed.update()
    assert installed.state()[2] != before[2] and installed.plugins()["enabled"] == ["guard"]


@pytest.mark.parametrize("damage", ["garbage {{{", "", "version = 99\n", "address", "gone"])
def test_a_damaged_recorded_lock_is_rebuilt_and_said(installed, capsys, damage):
    from pathlib import Path

    from pm.environments import runtime_facts_path
    from pm.lock import Facts

    recorded = Path(Facts(runtime_facts_path(installed.core)).get("venv")["resolved_lock"])
    if damage == "gone":
        recorded.unlink()
    elif damage == "address":
        # A download address someone changed: the lock reads well and every fetch through it fails.
        text = recorded.read_text(encoding="utf-8")
        assert "/files/guard_dep-1.0-" in text
        recorded.write_text(text.replace("/files/guard_dep-1.0-", "/nowhere/guard_dep-1.0-"), encoding="utf-8")
    else:
        recorded.write_text(damage, encoding="utf-8")
    before = installed.state()
    installed.core_moves()
    installed.update()
    assert installed.state()[2] != before[2] and installed.environment_has("guard_dep")
    assert installed.plugins() == {"enabled": ["guard"]}
    if damage != "address":
        assert "rebuilt from the lock Hermes ships" in capsys.readouterr().err


@pytest.mark.parametrize("journal", [b"{half a", b"[]", b"{}", json.dumps(
    {"config": "/etc/config.yaml", "previous": None, "facts_before": None, "config_after": "x"}).encode()])
def test_a_damaged_journal_is_set_aside_and_said(installed, capsys, journal):
    from pm.environments import install_state_dir

    path = install_state_dir(installed.core) / "publication.json"
    path.write_bytes(journal)
    installed.core_moves()
    installed.update()
    assert not path.exists()
    kept = list(path.parent.glob("publication.json.damaged-*"))
    assert len(kept) == 1 and kept[0].read_bytes() == journal
    assert "publication.json" in capsys.readouterr().err
    assert installed.environment_has("guard_dep")


def test_the_install_command_also_goes_on_without_a_broken_plugin(installed, monkeypatch):
    """Installers update through a bare ``pm install``; naming an extra still refuses, as a person's choice."""
    from pm import cli

    installed.plugin("rival", "guard-dep==9.9")
    installed.enable("guard", "rival")
    monkeypatch.setattr("pm.install._feature_policy", lambda extras, repair: (None, None))
    real_lock = PythonEnvironment.lock
    monkeypatch.setattr(PythonEnvironment, "lock", lambda self, source, **kwargs: real_lock(self, source, **kwargs))
    text = (installed.core / "pyproject.toml").read_text(encoding="utf-8")
    (installed.core / "pyproject.toml").write_text(text.replace(
        "[tool.uv]", "[project.optional-dependencies]\nall=[]\nmore=[]\n[tool.uv]", 1), encoding="utf-8")
    installed.core_moves()
    assert cli._install_python_environments(["more"], sync=True, test_environment=None) == 1
    assert installed.plugins() == {"enabled": ["guard", "rival"]}
    assert cli._install_python_environments([], sync=True, test_environment=None) == 0
    assert installed.plugins()["disabled"] == ["rival"]
