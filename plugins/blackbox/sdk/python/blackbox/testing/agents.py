"""The test engine's agents operations: ``agents.list``, the instances (``agents.instances``, ``agents.instance``)
and the coverage (``agents.coverage``), served from the lists a test may change (``fake.agents``, ``.instances``,
``.coverage``)."""

from __future__ import annotations

import time
from typing import Callable

from .. import models


def seeded() -> tuple[list[models.AgentInstance], list[models.AgentCoverage]]:
    """One running Claude Code session and its coverage row: what a fresh test engine serves."""
    now = time.time()
    return ([models.AgentInstance(id="claude-code:0000000000000001", agent="claude-code", kind="session", status="live",
                                  started=now, last=now, project="demo")],
            [models.AgentCoverage(agent="claude-code", name="Claude Code", state="hooked")])


def serve(fake, op: str, ident: str, query: dict, *, plain: Callable[[object], object],
          missing: Callable[[], object]) -> object:
    """The answer to one agents operation (*plain*: a record as JSON; *missing*: the test engine's 404)."""
    if op == "agents.instances":
        ended = query.get("state") == "ended"
        return {"items": plain([item for item in fake.instances if (item.status == "ended") == ended]), "next_cursor": None}
    if op == "agents.instance":
        return next((item for item in fake.instances if item.id == ident), None) or missing()
    rows = {"agents.list": fake.agents, "agents.coverage": fake.coverage}.get(op)
    return {"items": plain(rows), "next_cursor": None} if rows is not None else missing()


__all__ = ["seeded", "serve"]
