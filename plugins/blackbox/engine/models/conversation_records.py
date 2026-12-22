"""The public records of conversation text through v1 (DEC-290, design §16.6): served only to the owner, only while
the person's switch allows it (``engine.conversation.serving``), one occurrence at a time, every read audited first.

* ``ConversationTurn`` — one turn around a finding: who spoke (user, assistant, system, tool) and the text, known
  secrets removed (kept bounded by the audit log: at most 3,000 characters a turn).
* ``FindingConversation`` — one finding occurrence, and (asked for, and allowed) its conversation and the tool input.

Standard library only, like ``records``; registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .records import Finding, one_of


@dataclass(frozen=True)
class ConversationTurn:
    """One turn of the conversation around a finding."""

    role: str = one_of("user", "assistant", "system", "tool", default="user")
    text: str = ""


@dataclass(frozen=True)
class FindingConversation:
    """One finding occurrence. ``conversation`` and ``tool_input`` are filled only when asked for
    (``include=conversation``) and allowed; ``included`` says which it was."""

    finding: Finding = field(default_factory=lambda: Finding(id="", category=""))
    included: bool = False
    conversation: tuple[ConversationTurn, ...] = ()
    tool_input: str = ""


__all__ = ["ConversationTurn", "FindingConversation"]
