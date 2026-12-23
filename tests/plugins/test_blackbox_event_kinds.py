"""The engine sends the ask and approval events a companion app needs, and the contract names only what it sends.

The v1 contract named ten event kinds, but the engine only ever sent ``finding`` (and ``gap``): a program waiting for
an ask or a held change waited forever, and the Python test engine sent kinds no Blackbox sends. Decided: the engine
sends the events the companion app needs from the places that create them, and the contract drops every kind the
engine does not send.

Contracts:
* an agent's ask, opened where every ask is opened (File Shield's request store), is an ``ask.waiting`` event, and its
  answer an ``ask.answered`` one: both about that agent and its instance (an agent reads only its own), and neither
  carries the owner-only sentence, the project or the agent's words;
* a change held for the person is one ``approval.waiting`` event (held again unchanged: none more), and its answer
  (approved, denied, or confirmed by the person) an ``approval.done`` one: no agent's, so only the person's own
  programs read them;
* the event log refuses a kind it does not name, and the contract's ``Event.kind`` is exactly the log's kinds;
* the Python test engine refuses to send a kind the engine never sends.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from plugins.blackbox.approvals.store import answer_message, sign
from tests.plugins._approvals import UNPINNED, pair_confirmed, unpinned_store

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "python"
KEY = bytes([9] * 32)
SETTINGS, AUDIT = "/api/settings", b'{"mode":"audit"}'


@pytest.fixture()
def log(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    from plugins.blackbox.kernel import event_log
    return event_log


def _events(log, **scope) -> list[dict]:
    return [row for row in log.after("", **scope).items if row["kind"] != "gap"]


def test_an_agents_ask_and_its_answer_are_events_about_that_agent_only(log):
    from plugins.blackbox.shields.files.sandbox.permissions import requests
    requests.reset()
    opened = requests.raise_request("network-outbound", "codex", "codex:1", "/Users/me/secret-project",
                                    "fetch https://example.invalid/private")
    assert opened is not None
    requests.take(opened.id)
    events = _events(log)
    assert [(row["kind"], row["ref"], row["agent"]) for row in events] == [
        ("ask.waiting", opened.id, "codex"), ("ask.answered", opened.id, "codex")]
    assert len(_events(log, agent="codex", instance="codex:1")) == 2 and _events(log, agent="codex", instance="codex:2") == []
    for row in events:
        assert "secret-project" not in row["summary"] and "example.invalid" not in row["summary"]
    assert _events(log, agent="claude-code") == []


def test_a_held_change_and_its_answer_are_events_only_the_persons_programs_read(log):
    store = unpinned_store()
    assert pair_confirmed(store, KEY)
    held = store.hold(SETTINGS, AUDIT, ["Switch from Block to Audit mode"])
    store.hold(SETTINGS, AUDIT, ["Switch from Block to Audit mode"])   # the same change again: no second event
    assert store.answer(held.id, True, sign(KEY, answer_message("approve", held)), caller=UNPINNED)
    mine = [(row["kind"], row["ref"]) for row in _events(log) if row["ref"] == held.id]
    assert mine == [("approval.waiting", held.id), ("approval.done", held.id)]
    assert all(row["agent"] == "" for row in _events(log) if row["ref"] == held.id)
    assert not [row for row in _events(log, agent="codex") if row["ref"] == held.id]


def test_a_denied_and_a_confirmed_change_each_end_with_approval_done(log):
    store = unpinned_store()
    assert pair_confirmed(store, KEY)
    denied = store.hold(SETTINGS, AUDIT, ["Switch from Block to Audit mode"])
    assert store.answer(denied.id, False, sign(KEY, answer_message("deny", denied)), caller=UNPINNED)
    confirmed = store.hold("/api/protection/stop", b"{}", ["Stop Blackbox"])
    assert store.approve_confirmed(confirmed.id)
    done = {row["ref"] for row in _events(log) if row["kind"] == "approval.done"}
    assert {denied.id, confirmed.id} <= done


def test_the_log_refuses_a_kind_it_does_not_name_and_the_contract_names_exactly_its_kinds(log):
    from plugins.blackbox.engine import models
    from plugins.blackbox.engine.models.fields import choices
    assert log.emit("verdict.blocked", "x") is None and _events(log) == []
    assert set(choices(models.Event, "kind")) == set(log.KINDS) | {"gap"}


def test_the_python_test_engine_refuses_a_kind_the_engine_never_sends():
    if str(SDK) not in sys.path:
        sys.path.insert(0, str(SDK))
    from blackbox.testing import FakeEngine
    with FakeEngine() as engine:
        with pytest.raises(ValueError):
            engine.emit("shield.changed", "s-1")
        assert engine.emit("approval.waiting", "a-1").kind == "approval.waiting"
