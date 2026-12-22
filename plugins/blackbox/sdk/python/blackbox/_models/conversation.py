"""The engine SDK's conversation screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/conversation_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from .._record import _Record


@dataclass(frozen=True)
class ConversationTurn(_Record):
    """One turn of the conversation around a finding."""

    role: str = 'user'
    text: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ConversationTurn"]
