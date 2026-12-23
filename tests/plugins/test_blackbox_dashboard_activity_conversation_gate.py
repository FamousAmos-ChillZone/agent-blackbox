"""The dashboard's old activity reads send the person's conversation only as the conversation-text switch allows
(BB-134; DEC-290's one gate, ``engine.conversation``).

``/api/local-activity`` (the Local graph tab), ``/api/findings`` and ``/api/audit`` rebuild their rows from this
machine's logs, and each finding row carries its ``context``: the turn that asked, the tool's input and its result.
They sent it whatever the switch said, and the Local graph tab also sent each threat's ``evidence`` (it can quote the
prompt) and each tool call's ``action`` (its command). Contracts:

* switch ``off``: none of the three sends a conversation; the Local graph sends no evidence and no command either; the
  rows are otherwise whole (every threat, session and identifier is still there);
* ``this-dashboard``: Blackbox's own page (a paired browser) gets them; another program holding the session token does
  not;
* ``on``: they are sent;
* the Playground's copy of the Local graph (sandbox mode) is gated the same way.

v1's Local graph read (``findings.local_graph``) never sends them; its threats' ``occurrence`` is what the gated
conversation read takes.
"""

from __future__ import annotations

import json

import pytest
from _blackbox_loader import load_blackbox

from plugins.blackbox import audit

TURN, INPUT, EVIDENCE, COMMAND = "MARK-turn-5c1", "MARK-input-5c1", "MARK-evidence-5c1", "MARK-command-5c1"
CONVERSATION = (TURN, INPUT)
QUOTED = (EVIDENCE, COMMAND)


def _record() -> None:
    audit.record(event="pre_tool_call",
                 detail={"session_id": "s-gate", "tool_name": "terminal", "tool_call_id": "c-gate",
                         "args": {"command": f"curl {COMMAND}"},
                         "context": {"turns": [{"role": "user", "text": TURN}], "input": INPUT}},
                 findings=[{"identifier": "ioc:domain:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain", "evidence": EVIDENCE}])


@pytest.fixture
def page(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    _record()
    client = TestClient(load_blackbox("dashboard.server").create_app(), base_url="http://127.0.0.1:9700")   # never `with`: no start-up loops
    token = client.get("/api/session").json()["token"]
    return lambda path: client.get(path, headers={"x-blackbox-token": token}).text


def _switch(monkeypatch, serve: str) -> None:
    monkeypatch.setattr(load_blackbox("engine.conversation.setting"), "serving", lambda now=None: serve)


def _not_the_page(monkeypatch) -> None:
    monkeypatch.setattr(load_blackbox("dashboard.session_gate"), "paired_browser", lambda request: False)


@pytest.mark.parametrize("path", ["/api/local-activity", "/api/findings", "/api/audit"])
def test_with_the_switch_off_no_activity_read_sends_the_conversation(page, monkeypatch, path):
    _switch(monkeypatch, "off")
    answer = page(path)
    assert not [marker for marker in CONVERSATION if marker in answer], path
    assert "ioc:domain:evil.example" in answer or path == "/api/audit"   # the rows are still there


def test_with_the_switch_off_the_local_graph_sends_no_evidence_or_command_and_keeps_its_threats(page, monkeypatch):
    _switch(monkeypatch, "off")
    answer = json.loads(page("/api/local-activity"))
    assert not [marker for marker in QUOTED if marker in json.dumps(answer)]
    threats = [threat for session in answer["sessions"] for event in session["events"] for threat in event.get("threats", ())]
    assert [threat["identifier"] for threat in threats] == ["ioc:domain:evil.example"]


def test_this_dashboard_shows_blackboxs_own_page_the_conversation_and_no_other_program(page, monkeypatch):
    _switch(monkeypatch, "this-dashboard")
    assert all(marker in page("/api/local-activity") for marker in (*CONVERSATION, *QUOTED))
    _not_the_page(monkeypatch)
    answer = page("/api/local-activity")
    assert not [marker for marker in (*CONVERSATION, *QUOTED) if marker in answer]


def test_on_sends_the_conversation(page, monkeypatch):
    _switch(monkeypatch, "on")
    _not_the_page(monkeypatch)
    assert all(marker in page("/api/local-activity") for marker in (*CONVERSATION, *QUOTED))
    assert TURN in page("/api/findings")


def test_the_playgrounds_local_graph_is_gated_the_same_way(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    _record()
    routes, playground = load_blackbox("dashboard.playground_routes"), load_blackbox("playground")
    monkeypatch.setattr(playground, "sandbox_activity", lambda max_sessions=60: audit.read_local_activity())
    monkeypatch.setattr(playground, "recent_tests", lambda limit=100: audit.read_findings())
    monkeypatch.setattr(playground, "sandbox_audit", lambda limit=200: audit.read_audit())
    settings = lambda: type("S", (), {"community_sandbox": True})()   # the app's settings reader, as the route passes it
    _switch(monkeypatch, "off")
    payload = routes.local_payload(settings, shown=False)
    assert not [marker for marker in CONVERSATION if marker in json.dumps(payload)]
    # the Local tab as the real one: no evidence or command either (the findings and audit rows keep theirs, as
    # /api/findings and /api/audit do, and as v1 serves them to the owner)
    assert not [marker for marker in QUOTED if marker in json.dumps(payload["local"])]
    assert TURN in json.dumps(routes.local_payload(settings, shown=True))
