"""The answer every OS gives to "is this agent's process really inside Blackbox's sandbox?"
(``platform.process_is_sandboxed(pid)``; DEC-265's session-start guard).

Only :attr:`SandboxCheck.SANDBOXED` reads as sandboxed. :attr:`SandboxCheck.COULD_NOT_TELL` (something could not be
read, the process is gone, or the asker is no reference) never does, so a gate takes the protective branch on it
(LES-159): test ``answer.sandboxed`` or ``answer is SandboxCheck.SANDBOXED``, never "not NOT_SANDBOXED".

Usage::

    answer = platform.process_is_sandboxed(pid)
    if not answer.sandboxed:
        ...   # a HIGH event (and, in Block mode, refuse the agent's tool calls)
"""

from __future__ import annotations

from enum import Enum


class SandboxCheck(Enum):
    """Whether a process runs inside Blackbox's sandbox: proven in, proven out, or could not tell."""

    SANDBOXED = "sandboxed"
    NOT_SANDBOXED = "not-sandboxed"
    COULD_NOT_TELL = "could-not-tell"

    @property
    def sandboxed(self) -> bool:
        """True only for :attr:`SANDBOXED`."""
        return self is SandboxCheck.SANDBOXED


__all__ = ["SandboxCheck"]
