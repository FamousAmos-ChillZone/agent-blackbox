"""A tool call whose check ended because its hook stopped waiting: held without a verdict, and what is recorded of it.

WHY it ends (BB-259, LES-380): the engine's checks run on threads that share one processor, and an agent whose call was
refused for time asks again. Each check nobody waited for ran on beside the next one: 1.1 s alone, 3.6 s beside two.

WHAT is recorded: the hook's note says the call was refused unchecked: that. The hook finished its own check, or left no
word: the call is checked to its end after all (:func:`checked_now`), so nothing that would have been found is lost.

Usage::

    give_up(judged)          # the engine's check ended (``kernel.action_context.NobodyWaits``): held, raises NotAnswered
    checked_now(judged)      # a held one, judged now in the mode it was asked in
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING, NoReturn

from ....kernel import action_context
from .. import late_calls

if TYPE_CHECKING:
    from ..events import Judged


class NotAnswered(Exception):
    """The hook stopped waiting before its call was checked: there is no answer, least of all "allow"."""


def give_up(judged: Judged) -> NoReturn:
    """Hold *judged* (no verdict, ``unchecked`` its mode) for its hook's note, and say that there is no answer."""
    late_calls.given_up(judged)
    raise NotAnswered("the hook stopped waiting before its call was checked")


def checked_now(judged: Judged) -> Judged:
    """*judged* checked to its end, in the mode it was asked in; one that has its verdict already, as it is."""
    from .. import events   # late: events imports this package
    if not judged.unchecked:
        return judged
    with action_context.judging_here(), action_context.decided_in(judged.unchecked):   # nobody can be asked any more
        verdict = events._verdict(judged.event)
    blocked = verdict.get("decision") == "block"
    return replace(judged, verdict=verdict, blocked=blocked, decision=events._recorded_decision(judged.event, verdict, blocked),
                   findings=[{**finding, "tool_name": judged.event["tool_name"]} for finding in verdict.get("findings") or []],
                   notes=tuple(verdict.get("notes") or ()), unchecked="")


__all__ = ["NotAnswered", "checked_now", "give_up"]
