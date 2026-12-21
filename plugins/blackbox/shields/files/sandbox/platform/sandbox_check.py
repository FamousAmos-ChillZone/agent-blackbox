"""Whether a process really runs inside an agent sandbox, as every OS answers it — the ONE answer type the session-start
check reads (DEC-265's guard; security review H3). Each OS adds ``process_is_sandboxed(pid, reference_pid=None, *, digests=(),
started=None)`` to its own platform module (*digests*: the profile digests Blackbox rendered for that agent, none =
COULD_NOT_TELL; *started*: the start time the caller saw, which pins the pid) (macOS: the kernel's sandbox check; Linux: no_new_privs, the agent's own user and mount namespaces
and the launcher's cgroup scope); the facade answers :func:`not_told` for an OS that has none (LES-160).

Ask from OUTSIDE every sandbox (the dashboard): a process inside one is answered COULD_NOT_TELL. It is a tripwire for an
agent started round Blackbox's launcher, not proof against a process that imitates every mark.

Usage::

    answer = platform.process_is_sandboxed(pid)
    if not answer.sandboxed:
        ...   # recorded; in Block mode the session's tool calls are refused
"""

from __future__ import annotations

from enum import Enum
from typing import Collection, Optional


class SandboxCheck(Enum):
    """Proven in, proven out, or could not tell (the process was gone, the pid held nothing, the OS can not ask)."""

    SANDBOXED = "sandboxed"
    NOT_SANDBOXED = "not-sandboxed"
    COULD_NOT_TELL = "could-not-tell"

    @property
    def sandboxed(self) -> bool:
        """True only for :attr:`SANDBOXED` (LES-159: only the one value that proves it counts)."""
        return self is SandboxCheck.SANDBOXED


def not_told(pid: int, reference_pid: Optional[int] = None, *, digests: Collection[str] = (),
             started: Optional[float] = None) -> SandboxCheck:
    """The answer of an OS that can not ask yet: COULD_NOT_TELL, never a pass (LES-160)."""
    return SandboxCheck.COULD_NOT_TELL


__all__ = ["SandboxCheck", "not_told"]
