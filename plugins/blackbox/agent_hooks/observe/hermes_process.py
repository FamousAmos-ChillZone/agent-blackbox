"""Which running processes are sessions of the Hermes agent, and which of them wrote a line in Hermes's log.

WHY apart from ``observe.classify``: that one knows the coding agents, whose hooks prove a run is covered. Hermes has no
hook runner: an idle Hermes that loaded Blackbox says nothing, so listing every quiet one as unprotected would be a false
alarm. A Hermes process is looked for only when its log says a load failed (``agent_hooks.hermes_load``).

Usage::

    found = sessions(observe.read_table())            # every Hermes process, Blackbox's own commands left out
    wrote(found, logged_at)                           # the one that started just before that line, or None
"""

from __future__ import annotations

from pathlib import PurePath
from typing import Iterable, Mapping, Optional

from .. import observe   # the package's own process list and program reading (this module is loaded after it)

#: Hermes loads its plugins as it starts: a line belongs to a process that started at most this long before it. WHY
#: 20 s: Hermes gives one plugin 10 s (a real one failed 4 s after its start), and a longer reach would name a healthy one
#: opened before another that failed and ended.
LOAD_SECONDS = 20.0
#: Slack between the process list's start time and a log line's, both in whole seconds.
SLACK_SECONDS = 1.0
_MODULES = ("hermes_cli.main", "tui_gateway")
_PROFILE_OPTIONS = ("-p", "--profile")


def _is_session(proc: observe.Proc) -> bool:
    program, words = observe.program_of(proc)
    if PurePath(program).name != "hermes" and not program.startswith(_MODULES):
        return False
    while words and words[0].startswith("-"):   # `hermes -p work blackbox sync`: the options before the command
        words = words[2:] if words[0] in _PROFILE_OPTIONS else words[1:]
    return words[:1] != ["blackbox"]


def sessions(table: Mapping[int, observe.Proc]) -> list[observe.Proc]:
    """The Hermes processes in *table* that may hold a session; Blackbox's own ``hermes blackbox …`` are not."""
    return [proc for proc in table.values() if _is_session(proc)]


def wrote(found: Iterable[observe.Proc], logged_at: float, taken: Iterable[int] = ()) -> Optional[observe.Proc]:
    """The process of *found* that wrote a load line at *logged_at*: the last one started before it, within
    :data:`LOAD_SECONDS`. *taken*: pids another line was matched to, used again only when no other fits. None: it ended."""
    near = [proc for proc in found if -SLACK_SECONDS <= logged_at - proc.started <= LOAD_SECONDS]
    used = set(taken)
    return max(near, key=lambda proc: (proc.pid not in used, proc.started), default=None)
