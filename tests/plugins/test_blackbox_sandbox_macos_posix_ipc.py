"""A sandboxed macOS agent opens the person's POSIX shared memory (DOM-007 N1.15).

The default agent profile starts ``(allow default)`` and names no ``ipc-posix-shm*`` or
``ipc-posix-sem*`` rule, so the agent reaches every named POSIX shared-memory segment and semaphore of
the person's own programs: it reads or rewrites what they share, or holds their semaphores. Linux gives
every agent its own IPC namespace (``linux/private-shm``); Seatbelt has no namespace, so the profile must
refuse the names the agent did not make.

Contract: (1) the rendered default profile refuses ``ipc-posix-shm*`` and ``ipc-posix-sem*`` for names
outside the agent's own; (2) REAL Seatbelt: a segment a program outside the sandbox made can not be
opened from inside, while the same program outside opens it (the control). Red on the land tip. The
real test runs only on macOS: sandbox-exec, no prompt, no launchd job, the segment unlinked after.

The keychain's change segment (1.9.1 everyday sandbox, part 5): every program that uses the Security library
maps ``com.apple.AppleDatabaseChanged``, the segment the keychain service publishes when a keychain changes.
Claude Code reads its sign-in with ``/usr/bin/security``, which maps it, so the close refused it on every
sign-in. (3) REAL Seatbelt: inside the sandbox it opens for READING only; opening it to write stays refused.
(4) LIVE, a macOS VM only (it asks the keychain): the Keychain tool, asked for an item nobody made, answers
"not found" (44) and the sandbox logs no refusal of that segment.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
MAC = pytest.mark.skipif(sys.platform != "darwin", reason="the Seatbelt profile is rendered on macOS")
LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="asks the keychain: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")
#: The segment the keychain service publishes and every Security-library client maps.
KEYCHAIN_CHANGES = "com.apple.AppleDatabaseChanged"
#: ``security find-generic-password`` for an item that does not exist: "could not be found".
NOT_FOUND = 44

OPEN_SEGMENT = """
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.shm_open.restype = ctypes.c_int
fd = libc.shm_open(sys.argv[1].encode(), os.O_RDONLY, 0)
print("OPENED" if fd >= 0 else "REFUSED")
"""
#: ``OPEN_AS <name> read|write``: prints OPENED, or the errno (EPERM 1 is the sandbox's refusal).
OPEN_AS = """
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.shm_open.restype = ctypes.c_int
fd = libc.shm_open(sys.argv[1].encode(), os.O_RDONLY if sys.argv[2] == "read" else os.O_RDWR, 0)
print("OPENED" if fd >= 0 else f"errno {ctypes.get_errno()}")
"""


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    changes.reset()
    yield real
    changes.reset()


def _profile(home) -> str:
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    return sandbox.profile_path().read_text(encoding="utf-8")


@MAC
def test_the_default_profile_refuses_posix_ipc_it_did_not_make(home):
    text = _profile(home)
    assert "(deny ipc-posix-shm" in text, "the agent may open any POSIX shared-memory segment"
    assert "(deny ipc-posix-sem" in text, "the agent may open any POSIX semaphore"


@REAL
def test_inside_the_sandbox_a_segment_made_outside_can_not_be_opened(home):
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    name = f"/bbsec{uuid.uuid4().hex[:8]}"                      # short: macOS caps names at 31 bytes
    fd = libc.shm_open(name.encode(), os.O_CREAT | os.O_RDWR, 0o600)
    assert fd >= 0, "the control could not make a segment"
    try:
        os.close(fd)
        outside = subprocess.run([sys.executable, "-c", OPEN_SEGMENT, name], capture_output=True, text=True,
                                 timeout=30, check=False)
        assert outside.stdout.strip() == "OPENED", outside.stderr          # the control
        _profile(home)
        inside = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), sys.executable, "-c",
                                 OPEN_SEGMENT, name], capture_output=True, text=True, timeout=30, check=False)
        assert inside.stdout.strip() == "REFUSED", f"a sandboxed agent opened the person's segment: {inside.stdout}{inside.stderr}"
    finally:
        libc.shm_unlink(name.encode())


def _open_as(profile: str | None, mode: str, name: str = KEYCHAIN_CHANGES) -> str:
    command = [sys.executable, "-I", "-c", OPEN_AS, name, mode]
    if profile:
        command = ["/usr/bin/sandbox-exec", "-f", profile, *command]
    return subprocess.run(command, capture_output=True, text=True, timeout=30, check=False).stdout.strip()


@REAL
@pytest.mark.parametrize("run", range(3))
def test_inside_the_sandbox_the_keychain_change_segment_opens_for_reading_only(home, run):
    assert _open_as(None, "read") == "OPENED", "the control: the keychain service publishes the segment"
    _profile(home)
    profile = str(sandbox.profile_path())
    assert _open_as(profile, "read") == "OPENED", "the keychain tool can not map the keychain's change segment"
    assert _open_as(profile, "write") == "errno 1", "a sandboxed agent may write the keychain's change segment"


@LIVE
def test_live_the_keychain_tool_finds_a_made_up_item_missing_and_nothing_is_refused(home):
    """On a test Mac only: no real item is asked for, so nothing is read and no dialog is shown."""
    _profile(home)
    service = f"blackbox-probe-{uuid.uuid4().hex[:12]}"
    asked = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), "/usr/bin/security",
                            "find-generic-password", "-s", service, "-w"], capture_output=True, text=True,
                           timeout=60, check=False)
    assert asked.returncode == NOT_FOUND, asked.stderr
    logged = subprocess.run(["/usr/bin/log", "show", "--last", "1m", "--style", "compact", "--predicate",
                             f'sender == "Sandbox" AND eventMessage CONTAINS "{KEYCHAIN_CHANGES}"'],
                            capture_output=True, text=True, timeout=120, check=False).stdout
    assert "deny" not in logged, logged


@REAL
def test_only_the_exact_keychain_name_is_reopened_not_a_neighbour(home):
    """One byte longer (macOS caps names at 31 bytes): a prefix or a loose pattern would reopen it."""
    # WHY _posixshmem, not ctypes: shm_open takes its mode as a variadic argument, which ctypes passes wrongly
    # on Apple arm64 (the segment came out with mode 0o001, measured on 27.2.1); Python's own call is right.
    import _posixshmem
    neighbour = KEYCHAIN_CHANGES + "X"
    os.close(_posixshmem.shm_open(neighbour, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    try:
        assert _open_as(None, "read", neighbour) == "OPENED"          # the control
        _profile(home)
        assert _open_as(str(sandbox.profile_path()), "read", neighbour) == "errno 1", "a name beside the keychain's was reopened"
    finally:
        _posixshmem.shm_unlink(neighbour)
