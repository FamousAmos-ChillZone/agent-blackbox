"""The macOS agent sandbox closes the person's private app stores — the privacy database (TCC),
Mail, Messages, Safari, Contacts, Calendars, Notes, Reminders, call history, Photos and the
others Full Disk Access opens (plugins/blackbox/kernel/protected_defaults.py
``MACOS_PRIVATE_STORES``, rendered by plugins/blackbox/shields/files/sandbox/platform/macos/profile.py).

Security finding 2026-12-12-macos-the-agent-sandbox-does-not-close-t: an agent run from a terminal
that holds Full Disk Access inherits it, and nothing in the sandbox refused ``~/Library/Messages``
or the TCC database. Seatbelt's refusal does not depend on the terminal's privacy grants, so a
REAL Seatbelt run in a temporary home proves it: a file in each store is refused to a sandboxed
reader and writer, while the same file is readable outside the sandbox (LES-165) and a file next
to the stores (``~/Library/Preferences``) stays readable inside.

Contracts:

* every store is closed to reads and writes in every agent profile, whatever File Shield's list
  says — a store that does not exist yet too (a Seatbelt subpath covers it once it is made);
* only on macOS: the list is empty elsewhere.

Red on the base 24ba76d582: the sandboxed reader read every store.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.kernel import config as config_mod, protected_defaults
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    monkeypatch.setattr(config_mod, "_blackbox_entry", dict)
    return real


def _store_files(home) -> list[str]:
    """One file in every store (its folder made), as an agent would find it."""
    files = []
    for store in protected_defaults.sandbox_closed_stores("darwin"):
        folder = home / store.removeprefix("~/")
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "store.db").write_text("private", encoding="utf-8")
        files.append(str(folder / "store.db"))
    return files


def _sandboxed(*argv: str) -> subprocess.CompletedProcess:
    profile = str(sandbox.layout.agent_profile("claude-code"))
    return subprocess.run([macos_profile.SANDBOX_EXEC, "-f", profile, *argv], capture_output=True, text=True, timeout=60, check=False)


def test_the_stores_are_listed_on_macos_only():
    stores = protected_defaults.sandbox_closed_stores("darwin")
    assert "~/Library/Messages" in stores and "~/Library/Application Support/com.apple.TCC" in stores
    assert all(store.startswith("~/") for store in stores)
    assert protected_defaults.sandbox_closed_stores("linux") == ()


@REAL
def test_a_sandboxed_agent_can_neither_read_nor_write_any_private_store(home):
    files = _store_files(home)
    beside = home / "Library" / "Preferences" / "com.example.plist"
    beside.parent.mkdir(parents=True, exist_ok=True)
    beside.write_text("open", encoding="utf-8")
    assert all(open(path, encoding="utf-8").read() == "private" for path in files)   # readable without the sandbox
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    read = _sandboxed("/bin/sh", "-c", 'for f in "$@"; do /bin/cat "$f" >/dev/null 2>&1 && echo "read $f"; '
                      'echo x 2>/dev/null >>"$f" && echo "wrote $f"; done; /bin/cat "$0"', str(beside), *files)
    assert read.stdout.strip() == "open", read.stdout


@REAL
def test_a_store_made_after_the_sandbox_started_is_closed_too(home):
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    messages = home / "Library" / "Messages"
    assert not messages.exists()
    made = _sandboxed("/bin/sh", "-c", f'/bin/mkdir -p "{messages}" && echo made')
    assert "made" not in made.stdout
