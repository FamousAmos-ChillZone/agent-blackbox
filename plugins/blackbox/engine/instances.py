"""The agents screen's instances and coverage, read from ``agent_hooks`` and mapped to the public records (engine SDK A3,
design §17; DEC-298). Pattern: **Adapter** (the tracker's rows in, ``models.AgentInstance`` / ``AgentCoverage`` out).

An agent reads only its OWN instance and the sub-agents it started (security review U1): *instance* is the one the
connection resolved to (``agent_hooks.instance_of``); "" for an agent means none could be told, and it reads nothing
(LES-159). The owner (*agent* None) reads every one.

Usage::

    live(agent=None, instance="")                     # tuple[AgentInstance, ...]: running now, or ended in the last minute
    ended(limit=20, cursor=None, agent=None, instance="")   # (items, next cursor): the history, newest first
    one(instance_id, agent=None, instance="")          # AgentInstance or None
    coverage()                                         # tuple[AgentCoverage, ...]
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Optional

from . import models

#: The most instances one history page holds (the tracker's own bound).
MAX_HISTORY_PAGE = 200


def to_instance(row: Mapping[str, Any]) -> models.AgentInstance:
    """One tracker row (``agent_hooks.instances.views``) as the public record: no prompt text, pid, path or profile."""
    action = row.get("last_action") or {}
    last_action = " ".join(part for part in (str(action.get("tool") or ""), str(action.get("what") or "")) if part)
    return models.AgentInstance(
        id=str(row["key"]), agent=str(row.get("agent") or ""), kind=str(row.get("kind") or "session"),
        status=str(row.get("status") or ("ended" if row.get("ended") is not None else "live")),
        started=float(row.get("started") or 0), last=float(row.get("last") or 0),
        ended=float(row["ended"]) if row.get("ended") is not None else None, end_reason=str(row.get("end_reason") or ""),
        parent=str(row.get("parent") or ""), sub_agents=tuple(str(sub["key"]) for sub in row.get("sub_agents") or ()),
        project=str(row.get("folder") or ""), task=str(row.get("task") or ""), model=str(row.get("model") or ""),
        launch=str(row.get("launch") or ""), protection=str(row.get("protection") or "hooks"),
        protection_label=str(row.get("protection_label") or ""), waiting_for=str(row.get("waiting_for") or ""),
        checked=int(row.get("checked") or 0), refused=int(row.get("refused") or 0), flagged=int(row.get("flagged") or 0),
        too_late=int(row.get("too_late") or 0), last_action=last_action[:200], root_note=str(row.get("root_note") or ""))


def _flattened(rows: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Each session row and, after it, every sub-agent row under it (the tracker nests them)."""
    out: list[Mapping[str, Any]] = []
    for row in rows:
        out.append(row)
        out.extend(_flattened(row.get("sub_agents") or ()))
    return out


def _visible(row: Mapping[str, Any], agent: Optional[str], instance: str) -> bool:
    """The owner sees every row; an agent only its own instance and the sub-agents it started."""
    if agent is None:
        return True
    return bool(instance) and row.get("agent") == agent and instance in (row.get("key"), row.get("parent"))


def live(agent: Optional[str] = None, instance: str = "") -> tuple[models.AgentInstance, ...]:
    """The instances running now (or ended in the last minute), sessions first in start order, each followed by its
    sub-agents."""
    from .. import agent_hooks
    tree = agent_hooks.tracking.live()
    sessions = [row for product in tree.get("products") or () for profile in product.get("profiles") or ()
                for row in profile.get("instances") or ()]
    return tuple(to_instance(row) for row in _flattened(sessions) if _visible(row, agent, instance))


def ended(limit: int = 20, cursor: Optional[str] = None, agent: Optional[str] = None,
          instance: str = "") -> tuple[tuple[models.AgentInstance, ...], Optional[str]]:
    """The ended sessions, newest first, a page at a time (*cursor*: the previous page's next cursor, the ``ended``
    time its last row had). An agent's history is its own instance, when it has ended."""
    from .. import agent_hooks
    try:
        before = float(cursor) if cursor else 0.0
    except ValueError:
        before = 0.0
    page = agent_hooks.tracking.history(limit=max(1, min(int(limit), MAX_HISTORY_PAGE)), before=before)
    rows = [row for row in page.get("instances") or () if _visible(row, agent, instance)]
    following = page.get("next_before")
    return tuple(to_instance(row) for row in rows), (str(following) if following and agent is None else None)


def one(instance_id: str, agent: Optional[str] = None, instance: str = "") -> Optional[models.AgentInstance]:
    """One instance by its id; None when there is none, or it is not the asking agent's."""
    from .. import agent_hooks
    found = agent_hooks.tracking.detail(instance_id)
    row = (found or {}).get("instance")
    return to_instance(row) if row and _visible(row, agent, instance) else None


def coverage() -> tuple[models.AgentCoverage, ...]:
    """Each coding agent kind Blackbox knows on this machine, with its processes running now with no session."""
    from .. import agent_hooks
    unprotected: dict[str, int] = {}
    for run in agent_hooks.tracking.live().get("unprotected") or ():
        unprotected[str(run.get("agent") or "")] = unprotected.get(str(run.get("agent") or ""), 0) + 1
    return tuple(models.AgentCoverage(agent=row.id, name=row.name, state=row.state, detail=row.detail,
                                      last_event=row.last_event, events=int(row.events),
                                      unprotected_runs=unprotected.get(row.id, 0)) for row in agent_hooks.rows())


__all__ = ["MAX_HISTORY_PAGE", "coverage", "ended", "live", "one", "to_instance"]
