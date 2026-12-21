"""Whether a process is really inside an agent sandbox, as every OS answers it (the session-start check: the hooks
ask the system, never a launcher's own word, so an agent started round Blackbox's launcher is seen).

Usage::

    platform.process_is_sandboxed(pid)   # SandboxCheck.SANDBOXED / NOT_SANDBOXED / COULD_NOT_TELL
"""

from __future__ import annotations

from enum import Enum
from typing import Collection, Optional


class SandboxCheck(Enum):
    """The answer. COULD_NOT_TELL is never read as sandboxed: the process was gone, the pid held nothing, or the OS
    has no way to ask (LES-159: only the one value that proves it counts)."""

    SANDBOXED = "sandboxed"
    NOT_SANDBOXED = "not-sandboxed"
    COULD_NOT_TELL = "could-not-tell"


def not_told(pid: int, reference_pid: Optional[int] = None, *, digests: Collection[str] = (),
             started: Optional[float] = None) -> SandboxCheck:
    """The answer of an OS that can not ask yet (explicit, never a silent pass: LES-160)."""
    return SandboxCheck.COULD_NOT_TELL


__all__ = ["SandboxCheck", "not_told"]
