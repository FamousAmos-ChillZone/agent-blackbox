"""The v1 read of conversation text (DEC-290, design §16): one finding occurrence, and (``include=conversation``)
the conversation around it, served by ``engine.conversation`` in its fixed order — the occurrence, the caller, the
person's switch, the audit row, then the answer.

Usage::

    CONVERSATION_HANDLERS["findings.occurrence"](call)   # -> a JSON response

Owner only (the route table's scope). "The page the engine served" is the paired browser's cookie as well as the
bearer (``session_gate.paired_browser``: security review S1).
"""

from __future__ import annotations

from typing import Any, Callable

from ... import engine
from ..session_gate import paired_browser
from . import answers
from .handlers import Call


def _occurrence(call: Call) -> Any:
    include = (call.query.get("include") or "") == "conversation"
    try:
        return answers.ok(engine.conversation.finding_conversation(call.ident, include=include, asker=_asker(call)))
    except engine.conversation.Refused as refused:
        return answers.error(call.request, refused.status, refused.code, refused.words)


def _asker(call: Call) -> Any:
    return engine.conversation.Asker(verified=call.caller.verified, dashboard_page=paired_browser(call.request),
                                     program=call.caller.program, pid=call.caller.pid)


def _kept_prompt(call: Call) -> Any:
    try:
        return answers.ok(engine.conversation.kept_prompt(call.ident, call.query.get("entry") or "", asker=_asker(call)))
    except engine.conversation.Refused as refused:
        return answers.error(call.request, refused.status, refused.code, refused.words)


CONVERSATION_HANDLERS: dict[str, Callable[[Call], Any]] = {"findings.occurrence": _occurrence,
                                                           "agents.kept_prompt": _kept_prompt}

__all__ = ["CONVERSATION_HANDLERS"]
