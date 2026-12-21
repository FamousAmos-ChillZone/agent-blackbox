"""What a process is, and stopping one, for the ``stop-processes`` broker (outside the sandbox).

Usage::

    describe(8240)      # ProcessFacts(uid=501, path="/opt/homebrew/bin/node", args="node server.js", started="Thu Nov 26 …")
    terminate(8240, still_the_one)     # True when the signal was sent
"""

from __future__ import annotations

import os
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path
from platform import machine
from typing import Callable, Optional

from ......kernel import constants
from ..sandbox_check import SandboxCheck
from .launchers import LAUNCH_CONTROL, LAUNCH_PROBE_PREFIX, STARTED_FOLDER

PS = "/bin/ps"
TIMEOUT_SECONDS = 5
#: How a sentence names this operating system ("it is part of macOS").
SYSTEM_NAME = "macOS"
#: Where macOS's own programs live: never stopped for an agent.
SYSTEM_PREFIXES = ("/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/Library/Apple/", "/Library/Application Support/Apple/")


@dataclass(frozen=True)
class ProcessFacts:
    """One process: its owner's ``uid``, its program ``path``, its command line ``args`` and when
    it ``started`` (``ps -o lstart``, "" when unknown) — with *path*, what tells a process from a
    later one that got the same number."""

    uid: int
    path: str
    args: str
    started: str = ""


def _ps(words: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([PS, *words], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=TIMEOUT_SECONDS, check=False)


def describe(pid: int) -> Optional[ProcessFacts]:
    """The facts of *pid*, or None when it is not running (or can not be read)."""
    try:
        done = _ps(["-o", "uid=", "-o", "comm=", "-p", str(pid)])
        args = _ps(["-o", "args=", "-p", str(pid)]).stdout.strip()
        started = _ps(["-o", "lstart=", "-p", str(pid)]).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    head = done.stdout.strip().split(None, 1)
    if done.returncode != 0 or len(head) != 2 or not head[0].isdigit():
        return None
    return ProcessFacts(int(head[0]), head[1], args, started)


def is_system(path: str) -> bool:
    return path.startswith(SYSTEM_PREFIXES)


def terminate(pid: int, confirm: Callable[[], bool]) -> bool:
    """Asks *pid* to stop (SIGTERM) when *confirm* says yes; True when the signal was sent.
    macOS has no handle that pins a process, so the check runs immediately before the signal."""
    if not confirm():
        return False
    try:
        os.kill(pid, signal.SIGTERM)   # windows-footgun: ok (macOS module)
    except OSError:
        return False
    return True


#: ``sandbox_check``'s filter types: none, and a Mach service's global name.
_NO_FILTER, _GLOBAL_NAME = 0, 2


def started_folder() -> Path:
    """Where the launcher records each start by its nonce (``sandbox.layout.started_dir``, which imports this package,
    so the path is named here too; a drift test holds them together)."""
    return constants.blackbox_home() / "sandbox" / STARTED_FOLDER


def _alive(pid: int) -> bool:
    import psutil   # WHY here: only the session-start check asks (a core dependency)
    return psutil.pid_exists(pid)


def _sandbox_check(pid: int, operation: Optional[bytes] = None, name: Optional[bytes] = None) -> int:
    """``sandbox_check(pid, operation, filter, name)``: non-zero when *pid*'s profile refuses it (or, with no
    *operation*, when *pid* is sandboxed at all). WHY two call shapes: *name* is a variadic argument; Apple's arm64
    passes those on the stack, which ctypes reaches only as a ninth fixed argument after eight register words (LES-299;
    measured on macOS 27.2.1); x86_64 passes it like any fourth argument."""
    import ctypes   # WHY here: only the session-start check asks
    library = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    word, text = ctypes.c_int, ctypes.c_char_p
    if name is None:
        call = ctypes.CFUNCTYPE(word, word, text, word)(("sandbox_check", library))
        return call(pid, operation, _NO_FILTER)
    if machine() == "arm64":
        call = ctypes.CFUNCTYPE(word, word, text, word, word, word, word, word, word, text)(("sandbox_check", library))
        return call(pid, operation, _GLOBAL_NAME, 0, 0, 0, 0, 0, name)
    call = ctypes.CFUNCTYPE(word, word, text, word, text)(("sandbox_check", library))
    return call(pid, operation, _GLOBAL_NAME, name)


def _launched_by_blackbox(pid: int) -> Optional[bool]:
    """True when *pid*'s profile refuses a recorded launch's probe name and allows the control; None when the launches
    can not be read."""
    if _sandbox_check(pid, b"mach-lookup", LAUNCH_CONTROL.encode()):
        return False   # a deny-by-default profile: it refuses every name, ours included
    try:
        nonces = [entry.name for entry in started_folder().iterdir() if entry.is_file()]
    except FileNotFoundError:
        return False
    except OSError:
        return None
    return any(_sandbox_check(pid, b"mach-lookup", (LAUNCH_PROBE_PREFIX + nonce).encode()) for nonce in nonces)


def process_is_sandboxed(pid: int, reference_pid: Optional[int] = None) -> SandboxCheck:
    """Whether *pid* runs under a profile Blackbox's launcher started, asked of macOS (``sandbox_check``).
    SANDBOXED only when its profile refuses a recorded launch's probe name and allows the control name
    (``launchers.LAUNCH_PROBE_PREFIX`` / ``LAUNCH_CONTROL``); NOT_SANDBOXED for any other process, under another
    program's Seatbelt profile too; COULD_NOT_TELL for a pid of 0 or below, a process not there before or after the
    question (``sandbox_check`` answers 1 for a pid nobody holds and 0 for pid 0), or launches that can not be read.
    *reference_pid* is the Linux half's (a process to compare namespaces with); macOS ignores it."""
    if not isinstance(pid, int) or pid <= 0 or not _alive(pid):
        return SandboxCheck.COULD_NOT_TELL
    try:
        sandboxed = bool(_sandbox_check(pid))
        ours = _launched_by_blackbox(pid) if sandboxed else False
    except (OSError, AttributeError):
        return SandboxCheck.COULD_NOT_TELL
    if not _alive(pid) or ours is None:
        return SandboxCheck.COULD_NOT_TELL
    return SandboxCheck.SANDBOXED if ours else SandboxCheck.NOT_SANDBOXED

__all__ = ["SYSTEM_NAME", "SYSTEM_PREFIXES", "ProcessFacts", "describe", "is_system", "process_is_sandboxed", "started_folder", "terminate"]
