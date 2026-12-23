"""A shield's events through v1 carry the Playground's tests, marked, to the owner only (a companion app's move onto
the engine SDK v1, contract item 8, DEC-298). Contracts:

* while sandbox mode is on, ``GET /api/v1/shields/{id}/events`` serves the owner the shield's report read from the
  sandbox's own logs (the Playground's tests, ``audit.sandbox_run``) merged with the real one, newest first, each test
  marked ``sandbox: true`` and every real event ``sandbox: false`` — the old page's list (``dashboard.shields_routes``
  ``events_payload``: ``"sandbox": True`` on each test row, the page's SANDBOX tag);
* sandbox mode off, no test event is served (the old list reads them only then);
* a test event is cleaned and capped as a real one is, and never carries the person's request;
* an agent is refused the list, and the engine's list for any other reader (``Engine.shield_events`` without
  ``playground``) never holds a test event.
"""

from __future__ import annotations

import json

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

MARKER = "MARKER-a-playground-request-41c2"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _event(ts, identifier, *, asked="", story="a story"):
    contract = load_blackbox("shields.contract")
    session = contract.SessionSummary(id="s1", agent="claude-code", model="m", start="", end="", status="", steps=1)
    return contract.ShieldEvent(ts=ts, identifier=identifier, title=identifier, severity="high", outcome="blocked",
                                tool="Read", command="", asked=asked, logo="", story=story, session=session)


def _reports(monkeypatch, real, tests):
    """``shields.events`` answers *tests* inside ``audit.sandbox_run`` (the sandbox's own logs) and *real* outside."""
    audit = load_blackbox("audit")
    monkeypatch.setattr(load_blackbox("shields"), "events",
                        lambda shield_id: list(tests if audit.in_sandbox_run() else real) if shield_id == "trader" else [])


def _list(v1):
    answer = v1.client.get("/api/v1/shields/trader/events", headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 200
    return answer.json()


def test_the_owner_sees_the_playgrounds_tests_marked_in_time_order_with_the_real_events(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true")
    _reports(monkeypatch, real=[_event(3.0, "real-new"), _event(1.0, "real-old")], tests=[_event(2.0, "test-one")])
    as_plain_program(v1)
    page = _list(v1)
    assert [(item["identifier"], item["sandbox"]) for item in page["items"]] == [
        ("real-new", False), ("test-one", True), ("real-old", False)]
    assert page["next_cursor"] is None


def test_with_sandbox_mode_off_no_test_event_is_served_and_a_real_one_is_unmarked(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "false")
    _reports(monkeypatch, real=[_event(3.0, "real-new")], tests=[_event(2.0, "test-one")])
    as_plain_program(v1)
    assert [(item["identifier"], item["sandbox"]) for item in _list(v1)["items"]] == [("real-new", False)]


def test_a_test_event_is_cleaned_and_capped_and_never_carries_the_request(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true")
    _reports(monkeypatch, real=[], tests=[_event(2.0, "test\u200b-asked\x00", asked=MARKER, story=f"you asked {MARKER}"),
                                          _event(1.0, "test-long", story="s" * 9000)])
    as_plain_program(v1)
    page = _list(v1)
    asked, long = page["items"]
    assert MARKER not in json.dumps(page) and asked["asked"] == "" and asked["story"] == ""
    assert asked["identifier"] == "test-asked" and len(long["story"]) <= 8000
    assert asked["sandbox"] is True and long["sandbox"] is True


def test_an_agent_never_sees_a_test_event(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true")
    _reports(monkeypatch, real=[_event(3.0, "real-new")], tests=[_event(2.0, "test-one")])
    as_agent(v1)
    answer = v1.client.get("/api/v1/shields/trader/events")
    assert answer.status_code == 403 and "test-one" not in answer.text
    # The engine's list for any reader but the owner's route holds no test event: the default leaves them out.
    listed = v1.app.state.engine.shield_events("trader")
    assert [(each.identifier, each.sandbox) for each in listed] == [("real-new", False)]
