"""The agents screen's instances and coverage on v1 (engine SDK A3, design §17; DEC-298; security review U1).

Contracts:

* ``GET /api/v1/agents/instances`` — the owner reads every running instance, each session followed by its sub-agents;
  an agent reads only its OWN instance (the one its connection resolves to) and the sub-agents it started; an agent
  whose instance can not be told reads nothing (LES-159);
* ``?state=ended`` — the history, newest first, a page at a time;
* ``GET /api/v1/agents/instances/{id}`` — one instance; another instance's id answers 404 to an agent;
* ``GET /api/v1/agents/coverage`` — the owner's: each coding agent kind and its processes running with no session;
  an agent is refused;
* no record carries a prompt's text, a pid, a working folder path or a sandbox profile.
"""

from __future__ import annotations

import os
import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1
from _v1_app import as_plain_program as _as_plain_program

A, B, SUB = "claude-code:aaaaaaaaaaaaaaaa", "claude-code:bbbbbbbbbbbbbbbb", "claude-code:aaaaaaaaaaaaaaaa/0123456789ab"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _instances(v1, *, ended_b: bool = False):
    """Two claude-code sessions in two projects and a sub-agent of the first. The asking process is THIS test process;
    session A's agent process is its parent (an ancestor), session B's no ancestor of it."""
    instances = load_blackbox("agent_hooks.instances")
    model = load_blackbox("agent_hooks.instances.model")
    now = time.time()
    rows = ((A, "session", "", os.getppid(), "project-a", None), (B, "session", "", 999_999_999, "project-b", now if ended_b else None),
            (SUB, "sub-agent", A, 0, "project-a", None))
    for key, kind, parent, pid, folder, ended in rows:
        instances.store.put(model.Instance(key=key, agent="claude-code", kind=kind, parent=parent, started=now,
                                           last=now, pid=pid, folder=folder, cwd=f"/Users/me/{folder}", task="a task",
                                           sandbox_profile="/x.sb#1", ended=ended, end_reason="quiet" if ended else ""),
                            flush=True)
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)


def _owner(v1, path):
    _as_plain_program(v1)
    return v1.client.get(path, headers={"X-Blackbox-Token": v1.bearer})


def test_the_owner_reads_every_running_instance_each_session_followed_by_its_sub_agents(v1):
    _instances(v1)
    items = _owner(v1, "/api/v1/agents/instances").json()["items"]
    assert [item["id"] for item in items] == [A, SUB, B]
    first = items[0]
    assert (first["kind"], first["status"], first["project"], first["sub_agents"]) == ("session", "live", "project-a", [SUB])
    assert items[1]["parent"] == A
    shown = repr(items)
    assert "/Users/me" not in shown and "x.sb" not in shown and "pid" not in items[0]


def test_an_agent_reads_only_its_own_instance_and_the_sub_agents_it_started(v1):
    _instances(v1)
    assert [item["id"] for item in v1.client.get("/api/v1/agents/instances").json()["items"]] == [A, SUB]
    assert v1.client.get(f"/api/v1/agents/instances/{A}").status_code == 200
    assert v1.client.get(f"/api/v1/agents/instances/{B}").status_code == 404


def test_an_agent_whose_instance_can_not_be_told_reads_nothing(v1):
    _instances(v1)
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/x", signer="", agent="codex", read=True)
    assert v1.client.get("/api/v1/agents/instances").json()["items"] == []
    assert v1.client.get(f"/api/v1/agents/instances/{A}").status_code == 404


def test_the_history_holds_the_ended_sessions(v1):
    _instances(v1, ended_b=True)
    ended = _owner(v1, "/api/v1/agents/instances?state=ended").json()["items"]
    assert [item["id"] for item in ended] == [B] and ended[0]["status"] == "ended" and ended[0]["end_reason"] == "quiet"
    assert _owner(v1, "/api/v1/agents/instances?state=soon").status_code == 400


def test_the_coverage_is_the_owners_and_counts_each_kind(v1, monkeypatch):
    agent_hooks = load_blackbox("agent_hooks")
    row = agent_hooks.AgentRow("claude-code", "Claude Code", "hooked", "Blackbox's hooks are in its settings", "/x", 12.0, 3)
    monkeypatch.setattr(agent_hooks, "rows", lambda: [row])
    monkeypatch.setattr(agent_hooks.tracking, "live", lambda: {"unprotected": [{"agent": "claude-code"}, {"agent": "codex"}]})
    [item] = _owner(v1, "/api/v1/agents/coverage").json()["items"]
    assert item == {"agent": "claude-code", "name": "Claude Code", "state": "hooked",
                    "detail": "Blackbox's hooks are in its settings", "last_event": 12.0, "events": 3, "unprotected_runs": 1}
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    assert v1.client.get("/api/v1/agents/coverage").status_code == 403
