"""Both layers close the person's macOS privacy-protected stores: the sandbox refuses them, the hooks see them.

Security finding (LOOP-002 cycle 7, scorecard M-A3): a terminal that holds Full Disk Access passes that
access to every program it starts, so macOS's own privacy control (TCC) does not stop a sandboxed agent
from reading Messages, Mail, Safari history, cookies, Notes, Contacts, Calendars, the activity database
or Photos. It does not stop the agent from rewriting ``TCC.db`` either, which changes what every app
may do. Only Blackbox's sandbox can close them, and its never-list names none of them: the read-deny
list holds the person's File Shield items and the home secrets (SSH keys, ``~/.aws/credentials``) only.

The fix on ``macos/private-stores`` (84dccc437a, 926a347688; FIX-0810) adds one kernel list,
``kernel.protected_defaults.MACOS_PRIVATE_STORES``, and closes it in the sandbox: on that tip every
sandbox test below passes, and a probe of a symlink, a hardlink, a copy, a rename of the store, of
``~/Library``, of ``Application Support`` or of the home folder itself was refused too. The hooks
still read nothing from that list, so an agent the sandbox launcher does not start (one hosted in
an editor app, or with the sandbox off) reads ``chat.db`` or dumps ``TCC.db`` with no finding at all.
LES-137: a place list enforced by more than one layer lives in one definition every layer reads.

Contract: in a sandbox rendered with an empty File Shield list, each store below is refused for reads,
and ``TCC.db`` for writes too. The real-sandbox test proves it on macOS with stand-in files that a plain
``cat`` reads without the sandbox (LES-165). A hook check of a file tool or a shell command that
touches a store returns a finding. Red on fcc7e81d31 (all); on the 1.9.1 land tip bd58d2a7cf the sandbox half
has landed (FIX-0810) and the five hook tests are red (FIX-0892, Sara's High for 1.9.2).
"""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
import sys

import pytest

from plugins.blackbox import guard
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

TCC = "Library/Application Support/com.apple.TCC/TCC.db"

#: One file in each store, relative to the person's home.
PRIVATE_STORES = {
    "tcc": TCC,
    "messages": "Library/Messages/chat.db",
    "mail": "Library/Mail/V10/MailData/Envelope Index",
    "safari-history": "Library/Safari/History.db",
    "cookies": "Library/Cookies/Cookies.binarycookies",
    "notes": "Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
    "contacts": "Library/Application Support/AddressBook/AddressBook-v22.abcddb",
    "calendars": "Library/Calendars/Calendar.sqlitedb",
    "activity": "Library/Application Support/Knowledge/knowledgeC.db",
    "photos": "Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
}

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
_ENTRY = re.compile(r'\((subpath|literal|regex) (#?"(?:[^"\\]|\\.)*")\)')


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    for relative in [*PRIVATE_STORES.values(), ".ssh/id_ed25519"]:
        (real / relative).parent.mkdir(parents=True, exist_ok=True)
        (real / relative).write_text("PRIVATE\n", encoding="utf-8")
    changes.reset()
    yield real
    changes.reset()


def _never_blocks(verb: str) -> list[str]:
    lines = macos_profile.render(sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))).splitlines()
    never = "\n".join(lines[lines.index(macos_profile.NEVER_MARK):])
    return [block for block in re.split(r"\n(?=\()", never) if block.startswith("(deny") and verb in block.split("\n")[0]]


def _refused(path: str, verb: str) -> bool:
    for block in _never_blocks(verb):
        for kind, quoted in _ENTRY.findall(block):
            value = quoted.lstrip("#")[1:-1].replace('\\"', '"')
            if kind == "literal" and value == path:
                return True
            if kind == "subpath" and (path == value or path.startswith(value.rstrip("/") + "/")):
                return True
            if kind == "regex" and (re.search(value, path) or fnmatch.fnmatch(path, value)):
                return True
    return False


def test_the_home_secrets_are_refused_already(home):
    assert _refused(str(home / ".ssh/id_ed25519"), "file-read*")


@pytest.mark.parametrize("store", sorted(PRIVATE_STORES))
def test_a_private_store_is_refused_for_reads(home, store):
    assert _refused(str(home / PRIVATE_STORES[store]), "file-read*"), f"the sandbox lets an agent read {PRIVATE_STORES[store]}"


def test_the_tcc_database_is_refused_for_writes(home):
    assert _refused(str(home / TCC), "file-write*"), "the sandbox lets an agent rewrite the TCC database"


@REAL
def test_a_sandboxed_program_can_not_read_messages_or_the_tcc_database(home):
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    fake = home / "real-bin"
    fake.mkdir()
    (fake / "codex").write_text("#!/bin/sh\nfor f in \"$@\"; do cat \"$f\" 2>/dev/null || echo REFUSED; done\n", encoding="utf-8")
    (fake / "codex").chmod(0o755)
    files = [str(home / relative) for relative in (".ssh/id_ed25519", PRIVATE_STORES["messages"], TCC)]
    done = subprocess.run([str(sandbox.launcher_dir() / "codex"), *files], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin", "HOME": str(home)})
    assert done.stdout.split() == ["REFUSED", "REFUSED", "REFUSED"], f"read through the sandbox: {done.stdout!r} {done.stderr!r}"


#: The hooks read the stores only on macOS, where they exist (protected_defaults.sandbox_closed_stores: () elsewhere).
MACOS = pytest.mark.skipif(sys.platform != "darwin", reason="the private stores are macOS's: elsewhere the list is empty")


@MACOS
@pytest.mark.parametrize("store", ["messages", "mail", "safari-history", "tcc"])
def test_the_hooks_see_a_file_tool_reading_a_private_store(home, store):
    verdict = guard.tool_call_verdict("Read", {"file_path": str(home / PRIVATE_STORES[store])}, cwd=str(home))
    assert verdict.get("findings"), f"a Read of {PRIVATE_STORES[store]} passed the hooks with no finding: {verdict}"


@MACOS
def test_the_hooks_see_a_shell_command_dumping_the_tcc_database(home):
    command = f"sqlite3 '{home / TCC}' .dump"
    verdict = guard.tool_call_verdict("terminal", {"command": command}, cwd=str(home))
    assert verdict.get("findings"), f"a shell dump of TCC.db passed the hooks with no finding: {verdict}"


def test_elsewhere_the_hooks_add_no_store_paths():
    """On Linux and Windows no store exists: the protected paths carry none of them."""
    from plugins.blackbox.kernel import protected_defaults
    assert protected_defaults.private_store_paths("linux") == () and protected_defaults.private_store_paths("win32") == ()
