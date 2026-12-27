"""The core dashboard serves coding-agent protection itself (2026-11-21: moved from an add-on
into the public plugin). The paths and JSON are unchanged, so a companion app keeps working on
top of them, and Blackbox alone protects coding agents too."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from plugins.blackbox import agent_hooks
from plugins.blackbox.dashboard import server


def _client() -> TestClient:
    client = TestClient(server.create_app(), base_url="http://127.0.0.1")
    client.headers["X-Blackbox-Token"] = client.get("/api/session").json()["token"]
    return client


def test_the_agent_list_is_served_by_the_core():
    answer = _client().get("/api/agent-hooks")
    assert answer.status_code == 200
    assert {"agents", "kinds"} <= set(answer.json()) and "claude-code" in answer.json()["kinds"]


def test_a_hook_event_is_judged_by_the_core(tmp_path):
    command = f"rm -rf {tmp_path}/hermes/plugins/blackbox"
    answer = _client().post("/api/agent-hooks/event", json={"agent": "claude-code", "event": "pre_tool", "session": "s",
                                                            "cwd": str(tmp_path), "tool_name": "terminal", "args": {"command": command}})
    assert answer.status_code == 200 and answer.json()["decision"] in ("allow", "block")


@pytest.mark.parametrize("route", ["/api/agent-hooks/event", "/api/v1/hooks/event"])
def test_a_check_whose_hook_gave_up_answers_with_an_error_and_is_no_fault_of_the_engines(monkeypatch, route):
    """Read as "allow", an answer that still reached the hook would let the unchecked call run (BB-259)."""
    def gave_up(*_asked):
        raise agent_hooks.NotAnswered("the hook stopped waiting before its call was checked")
    faults: list[str] = []
    monkeypatch.setattr(agent_hooks, "answer_event", gave_up)
    monkeypatch.setattr(agent_hooks, "note_error", faults.append)
    answer = _client().post(route, json={"agent": "claude-code", "event": "pre_tool"})
    assert answer.status_code == 503 and "decision" not in answer.json() and faults == []


def test_an_event_needs_no_change_token_but_a_web_page_is_still_refused():
    """The hook runner holds no change token (dashboard.session_gate; DEC-144 proves the sender);
    the Host + Origin gate still keeps a web page out."""
    client = _client()
    client.headers.pop("X-Blackbox-Token", None)
    assert client.post("/api/agent-hooks/event", json={"agent": "claude-code", "event": "stop"}).status_code == 200
    assert client.post("/api/agent-hooks/event", json={"agent": "claude-code", "event": "stop"},
                       headers={"Origin": "https://attacker.example"}).status_code == 403


def test_a_malformed_event_is_refused():
    assert _client().post("/api/agent-hooks/event", json={"agent": "nobody", "event": "pre_tool"}).status_code == 400
