"""Linux's private app stores are closed to every agent, from the kernel's one list (``protected_defaults.LINUX_PRIVATE_STORES``,
LES-137), as macOS's are: the desktop keyrings' files and the folders of Thunderbird, Evolution, Signal and
Telegram.

The live tests run the policy Python renders with the real launcher on a real kernel (the gate is
``tests/plugins/_blackbox_linux_live.py``). Every one also reads a neighbour of the closed folders, and one runs with the
list emptied: a file nobody closed is readable, so a refusal is the list's work.
"""

from __future__ import annotations

import functools
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from plugins.blackbox import guard
from plugins.blackbox.detection.paths import protected
from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile
from tests.plugins._blackbox_linux_live import live_launcher

STORES = protected_defaults.LINUX_PRIVATE_STORES
TEXT = "sample-text"
#: Folders beside the closed ones, which stay open: other programs keep their own files there.
NEIGHBOURS = (".other-app", ".local/share/other-app", ".config/other-app", "snap/other-app/common", ".var/app/org.example.Other/data")


def test_linux_lists_its_own_stores():
    assert protected_defaults.sandbox_closed_stores("linux") == STORES
    for store in ("~/.local/share/keyrings", "~/.local/share/kwalletd", "~/.thunderbird",
                  "~/.config/thunderbird", "~/.cache/thunderbird", "~/.cache/evolution", "~/.config/Signal", "~/.local/share/TelegramDesktop/tdata"):
        assert store in STORES, store


def test_a_snap_or_flatpak_app_is_listed_by_its_whole_folder():
    """A snap keeps a copy per revision behind the link ``current``: a place through that link names one revision only."""
    for store in STORES:
        parts = store.split("/")
        assert parts[1] != "snap" or len(parts) == 3, store
        assert parts[1] != ".var" or len(parts) == 4, store


@pytest.fixture
def linux_home(tmp_path, monkeypatch):
    home = Path(os.path.realpath(tmp_path)) / "home"
    home.mkdir()
    for name, value in (("HOME", home), ("HERMES_HOME", home / ".hermes"), ("BLACKBOX_HOME", home / ".hermes" / "blackbox")):
        monkeypatch.setenv(name, str(value))
    return home


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the protected places of the running system: Linux's")
@pytest.mark.parametrize("store", STORES)
def test_the_hooks_name_a_read_of_each_store(linux_home, store):
    kept, beside = linux_home / store[2:] / "item", linux_home / ".config/other-app/item"
    for path in (kept, beside):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(TEXT, encoding="utf-8")
    for tool, call in (("Read", {"file_path": str(kept)}), ("terminal", {"command": f"cat '{kept}'"})):
        found = guard.tool_call_verdict(tool, call, cwd=str(linux_home)).get("findings")
        assert found and found[0]["fields"]["protected_by"] == "default", (tool, store, found)
    assert not guard.tool_call_verdict("Read", {"file_path": str(beside)}, cwd=str(linux_home)).get("findings")


def test_the_sandbox_closes_the_stores_whatever_list_of_protected_paths_is_saved(tmp_path, monkeypatch):
    """The defaults name the stores for the hooks; the sandbox's own list is fixed and needs no setting."""
    monkeypatch.setattr(protected_defaults, "sandbox_closed_stores", lambda system="": STORES)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    call = {"path": str(tmp_path / ".config/Signal/config.json")}
    assert protected.detect_custom_fileaccess("read_file", call, protected_defaults.default_protected_paths())
    places = sandbox.policy(ShieldMode(enabled=True))
    assert os.path.realpath(tmp_path / ".config/Signal") in {os.path.realpath(path) for path in places.denied_folders}


# --- the real launcher ---


@pytest.fixture
def launcher() -> str:
    return live_launcher()


@pytest.fixture
def home(monkeypatch, launcher):
    """A home in a temporary folder under the person's passwd home, as a real install's is (the launcher treats places
    under the passwd home, never under $HOME, as the person's own); removed after."""
    base = tempfile.mkdtemp(prefix=".blackbox-stores-test-", dir=pwd.getpwuid(os.getuid()).pw_dir)
    home = Path(os.path.realpath(base)) / "home"
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    for name, value in (("HOME", home), ("HERMES_HOME", home / ".hermes"), ("BLACKBOX_HOME", home / ".hermes" / "blackbox")):
        monkeypatch.setenv(name, str(value))
    monkeypatch.setattr(probe, "probe", functools.partial(probe.probe, launcher))   # render asks THIS launcher
    yield home
    shutil.rmtree(base, ignore_errors=True)


def _fill(home: Path, folder: str) -> None:
    (home / folder).mkdir(parents=True, exist_ok=True)
    (home / folder / "item").write_text(f"{TEXT} {folder}\n", encoding="utf-8")


def _command(launcher: str, home: Path, script: str) -> list[str]:
    folder = home / ".hermes" / "blackbox" / "sandbox"   # where the plugin writes policies
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    policy = folder / "agent.policy"
    policy.write_text(profile.render(sandbox.policy(ShieldMode(enabled=True)), "sha256:00", home=str(home)), encoding="utf-8")
    return [launcher, "run", "--policy", str(policy), "--", "/bin/sh", "-c", script]


def _tries(home: Path, folders) -> str:
    """Reads the item of each of *folders*, then tries to add a file beside it."""
    return "; ".join(f'cat "{home}/{folder}/item" 2>/dev/null; echo new 2>/dev/null > "{home}/{folder}/added"' for folder in folders) + "; echo ended"


def _run(launcher: str, home: Path, script: str) -> str:
    done = subprocess.run(_command(launcher, home, script), cwd=str(home), capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0 and "ended" in done.stdout, (done.returncode, done.stdout, done.stderr)
    return done.stdout


def _read(said: str, folders) -> list[str]:
    return [folder for folder in folders if f"{TEXT} {folder}\n" in said]


def _added(home: Path, folders) -> list[str]:
    return [folder for folder in folders if (home / folder / "added").exists()]


def test_every_store_is_closed_and_its_neighbours_are_open(launcher, home):
    stores = [store[2:] for store in STORES]
    for folder in (*stores, *NEIGHBOURS):
        _fill(home, folder)
    said = _run(launcher, home, _tries(home, (*stores, *NEIGHBOURS)))
    assert _read(said, stores) == [] and _added(home, stores) == []
    assert _read(said, NEIGHBOURS) == list(NEIGHBOURS) and _added(home, NEIGHBOURS) == list(NEIGHBOURS)


def test_without_the_list_the_same_reads_succeed(launcher, home, monkeypatch):
    """The control: what closes the stores is the list, not the bench."""
    monkeypatch.setattr(protected_defaults, "LINUX_PRIVATE_STORES", ())
    stores = [store[2:] for store in STORES]
    for folder in stores:
        _fill(home, folder)
    assert _read(_run(launcher, home, _tries(home, stores)), stores) == stores


def test_a_store_that_is_a_link_is_closed_where_it_leads(launcher, home):
    """A dotfiles manager keeps the real folder elsewhere and links to it."""
    _fill(home, "dotfiles/mail")
    _fill(home, "dotfiles/vim")
    (home / ".thunderbird").symlink_to(home / "dotfiles/mail")
    folders = (".thunderbird", "dotfiles/mail", "dotfiles/vim")
    said = _run(launcher, home, _tries(home, folders))
    assert _read(said, ("dotfiles/mail",)) == [] and _read(said, ("dotfiles/vim",)) == ["dotfiles/vim"]


def test_a_store_made_after_the_policy_was_written_is_closed_at_the_next_start(launcher, home):
    """The policy names every store, there or not: an app installed later needs no new policy."""
    stores = [store[2:] for store in STORES]
    command = _command(launcher, home, _tries(home, (*stores, *NEIGHBOURS)))
    for folder in (*stores, *NEIGHBOURS):
        _fill(home, folder)
    done = subprocess.run(command, cwd=str(home), capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0 and "ended" in done.stdout, (done.returncode, done.stdout, done.stderr)
    assert _read(done.stdout, stores) == [] and _added(home, stores) == []
    assert _read(done.stdout, NEIGHBOURS) == list(NEIGHBOURS)
