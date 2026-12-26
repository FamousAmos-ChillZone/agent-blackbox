"""The agents' actions went unchecked because the hook launcher found no Python: said once, and never "connected" over it.

A hook that can not run lets the agent go on (fail-open, by design). Two signals, because each misses what the other sees:

* the MARK (:data:`MARK`): the launcher leaves the time when it finds no Python. It is the only trace of a gap while the
  dashboard was not running, or between two looks. WHY in the hook spool (``protect.spool.folder``; BB-307): the launcher
  runs inside the agent's sandbox, which closes Blackbox's data folder, so the mark written there never existed;
* the LOOK (:func:`look`, every hook-watch look): the dashboard itself asks whether the launcher on disk finds a Python.
  WHY: the sandbox leaves the spool writable, so an agent can delete the mark or put something in its place.

The mark is not trusted: an agent can write one, so only its time is read, it never leaves this machine, and it raises at
most one finding in :data:`SAY_AGAIN_SECONDS`.

Usage::

    finding = look(lambda: bool(hooked_agents()))   # the HIGH finding to record, None when there is nothing new to say
    status(last_event, 900)                         # what an agent's status says instead of "connected", "" when nothing
"""

from __future__ import annotations

import shlex
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Optional

from ...kernel import constants
from ...kernel.bounded_files import read_json_object, write_json_object
from ..protect import spool

MARK = "no-python"
FINDING_ID = "self-protection:agent-hook-no-python"
PASSED_TITLE = "An AI agent's actions went unchecked: Blackbox's hook found no Python to run"
MISSING_TITLE = "AI agents are not checked: Blackbox's hook finds no Python to run"
HEALED_TITLE = "AI agents may have gone unchecked: Blackbox's hook found no Python to run"
#: The least time between two findings about marks. WHY: an agent can write marks, and one finding per look would push
#: the real ones out of the size-capped audit log.
SAY_AGAIN_SECONDS = 60 * 60
_TIME = "%Y-%m-%dT%H:%M:%SZ"
_RESUMED = "Checking resumed: the hooks have a Python again."
_STILL = "The hooks still have no Python: reinstall Blackbox, or the app that installed it."


def _own_mark() -> Path:
    """The mark in Blackbox's data folder: where the launcher falls back to, and an older one wrote."""
    return constants.blackbox_home() / "agent-hooks" / MARK


def _state_path() -> Path:
    return constants.blackbox_home() / "agent-hooks" / "unchecked.json"


def shell_lines() -> str:
    """The launcher's lines that leave the mark, quietly. ``set -C`` (never write over a file or through a link): an agent
    could put a link in the mark's place, and an agent outside the sandbox would then empty what it points at."""
    folder, own, when = shlex.quote(str(spool.folder())), shlex.quote(str(_own_mark())), f"date -u +{_TIME}"
    mark = shlex.quote(str(spool.folder() / MARK))
    return f"set -C\n{{ mkdir -p -m 700 {folder}; [ -e {mark} ] || {when} > {mark} || {when} > {own}; }} 2>/dev/null\n"


def _take_mark(now: float) -> Optional[float]:
    """When the launcher last left its mark (*now* when it holds no time of the past), the mark cleared; None without one."""
    notes = [spool.take_note(MARK)]
    try:
        notes.append(_own_mark().read_text(encoding="utf-8-sig").strip()[:64])
        _own_mark().unlink()
    except (OSError, ValueError):
        pass   # none there: the usual case
    times = [_moment(note, now) for note in notes if note is not None]
    return max(times) if times else None


def _moment(note: str, now: float) -> float:
    try:
        return min(now, datetime.strptime(note, _TIME).replace(tzinfo=UTC).timestamp())
    except ValueError:
        return now


def look(anyone_hooked: Callable[[], bool]) -> Optional[dict[str, Any]]:
    """One look: the launcher rewritten when it finds no Python, and the HIGH finding when that, or a mark, is news.
    *anyone_hooked*: whether any agent runs Blackbox's hooks (asked only when no Python is found)."""
    from . import path, python_now, write   # late: the launcher writes this module's lines
    now = time.time()
    marked = _take_mark(now)
    missing = path().is_file() and not python_now()
    if missing or marked is not None:
        write()   # rewritten with the Pythons there are now
    still = missing and not python_now()
    missing = missing and anyone_hooked()
    state = read_json_object(_state_path()) or {}
    if marked is None and not missing and not state.get("missing_said"):
        return None
    passed_said = float(state.get("passed_said") or 0)
    say_passed = marked is not None and not 0 <= now - passed_said < SAY_AGAIN_SECONDS
    say_missing = missing and not state.get("missing_said")
    last = now if missing else max(marked or 0, float(state.get("last") or 0))
    write_json_object(_state_path(), {"last": last, "passed_said": now if say_passed else passed_said,
                                      "missing_said": bool(still and (missing or state.get("missing_said")))},
                      what="when the agents' actions went unchecked")
    if not say_passed and not say_missing:
        return None
    advice = _STILL if still else _RESUMED
    if say_passed:
        when = datetime.fromtimestamp(marked or now, UTC).strftime(_TIME)
        return _finding(PASSED_TITLE, f"at {when}: the hook launcher found no Python and let the agent go on. {advice}", when)
    when = datetime.fromtimestamp(now, UTC).strftime(_TIME)
    if still:
        return _finding(MISSING_TITLE, f"The hook launcher finds no Python, so what the agents do is not checked. {advice}", when)
    return _finding(HEALED_TITLE, f"at {when}: the hook launcher named no Python that exists. {advice}", when)


def _finding(title: str, evidence: str, when: str) -> dict[str, Any]:
    return {"identifier": FINDING_ID, "category": "self-protection", "severity": "high", "title": title, "tool_name": "",
            "evidence": evidence[:400], "confirmed": False, "source": "custom", "fields": {"last": when}}


def status(last_event: float, seconds: float) -> str:
    """What an agent's status says when its hook finds no Python now, or found none in the last *seconds* and no action
    has been checked since (*last_event*: its last checked one); "" otherwise."""
    from . import path, python_now   # late: the launcher writes this module's lines
    if path().is_file() and not python_now():
        return ("What it does is not checked: Blackbox's hook finds no Python to run. Reinstall Blackbox, or the app that "
                "installed it.")
    last = float((read_json_object(_state_path()) or {}).get("last") or 0)
    if last_event < last and time.time() - last < seconds:
        return ("Some of what it did may not have been checked: for a while Blackbox's hook found no Python to run. It has one "
                "again; the next checked action shows it.")
    return ""


__all__ = ["FINDING_ID", "HEALED_TITLE", "MARK", "MISSING_TITLE", "PASSED_TITLE", "SAY_AGAIN_SECONDS", "look", "shell_lines", "status"]
