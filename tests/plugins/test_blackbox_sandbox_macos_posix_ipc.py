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
sign-in. The tool asks to read, create and write it, and answers the same with it refused (a test Mac's trace),
so the refusal was only a report, one pop-up per sign-in. (3) REAL Seatbelt: inside the sandbox it stays refused
to read, create and write, and the sandbox logs NO refusal of it, while a name one byte longer is refused WITH a
log line (the control that the log is live, and that only the exact name is quiet). With the ``keychain``
permission BLOCKED it is reported, named ``keychain`` (BB-049: the person's block must reach them as a keychain
refusal they can answer, not as an IPC one). (4) LIVE, a macOS VM only (it
asks the keychain): the Keychain tool, asked for an item nobody made, answers "not found" (44) and the sandbox logs
no refusal of that segment.
"""

from __future__ import annotations

import datetime
import os
import subprocess
import sys
import uuid

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.sbpl import REFUSAL_TAG
from tests.waiting import wait_until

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
#: ``OPEN_AS <name> read|create|write``: prints OPENED, or the errno (EPERM 1 is the sandbox's refusal).
#: ``create`` is the keychain tool's own open (``O_RDONLY | O_CREAT``); the segment already exists, so the
#: mode argument (passed wrongly by ctypes on Apple arm64, see below) is never used.
OPEN_AS = """
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.shm_open.restype = ctypes.c_int
flags = {"read": os.O_RDONLY, "create": os.O_RDONLY | os.O_CREAT, "write": os.O_RDWR}[sys.argv[2]]
fd = libc.shm_open(sys.argv[1].encode(), flags, 0)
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


def _since() -> str:
    """A ``log show --start`` time just before now. WHY a start, not ``--last``: under load the wait for a line
    can outlast a ``--last`` window, and the line then falls out of it."""
    return (datetime.datetime.now() - datetime.timedelta(seconds=2)).strftime("%Y-%m-%d %H:%M:%S")


def _refusals_logged(pid: str, since: str, tag: str = "") -> str:
    """The sandbox's refusals of the process *pid* since *since* (``log show``), only those carrying *tag* when
    given. WHY the tag goes in the predicate: the kernel keeps a rule's message in the event, but the compact line
    does not print it."""
    tagged_only = f' AND eventMessage CONTAINS "{tag}"' if tag else ""
    return subprocess.run(["/usr/bin/log", "show", "--start", since, "--style", "compact", "--predicate",
                           f'sender == "Sandbox" AND eventMessage CONTAINS "({pid})"{tagged_only}'],
                          capture_output=True, text=True, timeout=120, check=False).stdout


#: Prints its pid, then each name's open in each way: ``<name> <mode> OPENED|errno N``.
OPEN_EACH = """
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.shm_open.restype = ctypes.c_int
print(os.getpid())
for name in sys.argv[1:]:
    for mode, flags in (("read", os.O_RDONLY), ("create", os.O_RDONLY | os.O_CREAT), ("write", os.O_RDWR)):
        fd = libc.shm_open(name.encode(), flags, 0)
        print(name, mode, "OPENED" if fd >= 0 else f"errno {ctypes.get_errno()}")
"""


@REAL
def test_the_keychain_change_segment_stays_refused_and_is_not_reported(home):
    """One byte longer than the keychain's name (macOS caps names at 31 bytes): refused WITH a report."""
    # WHY _posixshmem, not ctypes: shm_open takes its mode as a variadic argument, which ctypes passes wrongly
    # on Apple arm64 (the segment came out with mode 0o001, measured on 27.2.1); Python's own call is right.
    import _posixshmem
    neighbour = KEYCHAIN_CHANGES + "X"
    os.close(_posixshmem.shm_open(neighbour, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    try:
        assert _open_as(None, "read") == _open_as(None, "read", neighbour) == "OPENED"   # the controls: both exist
        _profile(home)
        since = _since()
        done = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), sys.executable, "-I", "-c",
                               OPEN_EACH, KEYCHAIN_CHANGES, neighbour], capture_output=True, text=True, timeout=30,
                              check=False).stdout.split("\n")
        pid, opened = done[0], [line for line in done[1:] if line]
        assert all(line.endswith("errno 1") for line in opened) and len(opened) == 6, opened
        wait_until(lambda: neighbour in _refusals_logged(pid, since), timeout=60, what="the neighbour's refusal in the log")
        assert f" {KEYCHAIN_CHANGES}\n" not in _refusals_logged(pid, since) + "\n", "the keychain segment's refusal was reported"
    finally:
        _posixshmem.shm_unlink(neighbour)


def _keychain_blocked(home) -> str:
    profile = home / "keychain-blocked.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(home / "canary")), "", Allowances(refused=frozenset({"keychain"}))),
                       encoding="utf-8")
    return str(profile)


@MAC
def test_with_the_keychain_blocked_its_change_segment_is_refused_as_the_keychain(home):
    text = open(_keychain_blocked(home), encoding="utf-8").read()
    rule = next(line for line in text.splitlines() if f'"{KEYCHAIN_CHANGES}"' in line)
    assert "(with no-report)" not in rule and f'(with message "{REFUSAL_TAG}keychain")' in rule, rule


@REAL
def test_live_log_names_the_keychain_when_it_is_blocked(home):
    since = _since()
    done = subprocess.run(["/usr/bin/sandbox-exec", "-f", _keychain_blocked(home), sys.executable, "-I", "-c", OPEN_EACH,
                           KEYCHAIN_CHANGES], capture_output=True, text=True, timeout=30, check=False).stdout.split("\n")
    pid = done[0]
    assert all(line.endswith("errno 1") for line in done[1:] if line)
    wait_until(lambda: KEYCHAIN_CHANGES in _refusals_logged(pid, since, f"{REFUSAL_TAG}keychain"), timeout=60,
               what="the segment's refusal in the log, named keychain")
    assert KEYCHAIN_CHANGES not in _refusals_logged(pid, since, f"{REFUSAL_TAG}posix-ipc"), "the keychain refusal was named posix-ipc"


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
        profile = str(sandbox.profile_path())
        for mode in ("read", "create"):
            assert _open_as(profile, mode, neighbour) == "errno 1", f"a name beside the keychain's was reopened ({mode})"
    finally:
        _posixshmem.shm_unlink(neighbour)
