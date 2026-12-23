"""The engine SDK's conversation screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/conversation_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Mapping

from .._record import _Record


@dataclass(frozen=True)
class ConversationTurn(_Record):
    """One turn of the conversation around a finding."""

    role: Literal["user", "assistant", "system", "tool"] | str = 'user'  #: Who spoke: the user, the assistant, the system or a tool.
    text: str = ''  #: What was said, with known secrets removed (at most 3,000 characters).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class KeptPrompt(_Record):
    """A prompt the person chose to keep (``agent_activity.record_prompt_text``), as one entry of an agent instance's timeline: which instance and entry (``AgentAction.entry_id``), when, and its text (secrets removed when kept)."""

    instance: str = ""  #: The agent instance whose timeline holds the prompt.
    entry: str = ""  #: The timeline entry's id.
    at: float = 0.0  #: When the prompt was given, in seconds since 1970 (UTC).
    text: str = ''  #: The prompt's text, with secrets removed when it was kept.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PromptTextState(_Record):
    """Whether the text of the person's prompts is kept (``agent_hooks.prompt_text.status``): ``recording`` (their switch, ``agent_activity.record_prompt_text``), ``days`` (how long history, and so kept text, is kept), ``stored`` (timeline entries that hold text now), ``since`` (when the switch last changed; 0 = never) and the state in one plain ``statement``. Never a prompt's text."""

    recording: bool = False  #: True when the person's switch to keep the text of their prompts is on.
    days: int = 0  #: How many days history, and so any kept text, is kept.
    stored: int = 0  #: How many timeline entries hold prompt text now.
    since: float = 0.0  #: When the switch last changed, in seconds since 1970 (UTC); 0 when it never did.
    statement: str = ''  #: The state in one plain sentence for the person; never a prompt's text.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class WatchSuggestion(_Record):
    """A watch rule pre-filled from one stored finding (``watch``: a host or a package to watch before blocking): ``suggested`` False when the finding names neither, or is a watch rule's own finding; else its ``kind`` ("host" or "package"), the normalised ``value`` and a ``note`` naming the finding."""

    suggested: bool = False  #: False when the finding names no host or package to watch, or is a watch rule's own finding.
    kind: str = ''  #: What to watch: host or package; empty when nothing is suggested.
    value: str = ''  #: The host or package name to watch, normalised; empty when nothing is suggested.
    note: str = ''  #: A note naming the finding the suggestion came from; empty when nothing is suggested.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ConversationTurn", "KeptPrompt", "PromptTextState", "WatchSuggestion"]
