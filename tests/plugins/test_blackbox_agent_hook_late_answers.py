"""The audit says what became of a call, not what the engine answered to nobody (Linux live round, 1.10.0, row CON-01).

Under load the engine answered "allow" after the hook had stopped waiting and refused the call. The engine recorded its
answer, and the hook's own record was dropped as a repeat of it: 8 of 10 refused calls read "allow".
"""

from __future__ import annotations

import os
import time

import pytest

from plugins.blackbox import agent_hooks, audit, guard
from plugins.blackbox.agent_hooks import observe, tracking
from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.agent_hooks.protect import events, judge_here, late_calls, recorder, spool
from plugins.blackbox.kernel.agent_hosts import DECISION_TOO_LATE

REFUSED = {"decision": "block", "message": judge_here.NOT_CHECKED_IN_TIME}
VERDICTS = {"allow": {"findings": [], "blocked": [], "decision": "", "message": ""},
            "block": {"findings": [{"identifier": "escalation:terminal:x", "category": "escalation", "severity": "critical",
                                    "title": "t", "evidence": "e", "source": "public"}],
                      "blocked": ["escalation:terminal:x"], "decision": "block", "message": "Blocked."}}


@pytest.fixture(autouse=True)
def engine(monkeypatch, tmp_path):
    """``engine(answer)``: what the engine's check says from now on."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    store.reset()
    events._answered.clear()
    late_calls.reset()
    monkeypatch.setattr(observe.platform, "process_table", lambda: "")
    monkeypatch.setattr(observe.platform, "process_ancestry", lambda pid, limit: [])
    monkeypatch.setattr(agent_hooks, "_home", lambda: tmp_path)
    tracking._seen.update(at=0.0, table={}, running=[], pids=frozenset(), new_profiles=False)

    def says(answer: str) -> None:
        monkeypatch.setattr(guard, "tool_call_verdict", lambda **_: {key: list(value) if isinstance(value, list) else value
                                                                      for key, value in VERDICTS[answer].items()})
    says("allow")
    yield says
    recorder.settle(5.0)
    store.reset()
    late_calls.reset()


def _body(call: str = "c1") -> dict:
    return {"agent": "claude-code", "event": "pre_tool", "session": "s1", "cwd": "/w/shop", "sandboxed": True, "tool_name": "Bash",
            "args": {"command": "echo hello"}, "tool_call_id": call, "text": "", "pid": os.getpid()}


def _engine_answers(call: str = "c1", late_by: float = 1.0) -> None:
    events.answer_event({**_body(call), "answer_by": round(time.time() - late_by, 3)})
    assert recorder.settle(5.0)


def _hook_records(call: str = "c1", decided: str = "block", late: bool = True) -> None:
    assert judge_here._spooled(str(spool.folder()), _body(call), decided, late)


def _audit(call: str = "c1") -> list[str]:
    rows = [row for row in audit.read_audit(limit=200) if (row.get("detail") or {}).get("tool_call_id") == call]
    return [row["detail"]["decision"] for row in rows if row["event"] == "pre_tool_call"]


def _time_passes(monkeypatch) -> None:
    now = time.time()
    monkeypatch.setattr(late_calls.time, "time", lambda: now + late_calls.SETTLE_SECONDS + 5)


@pytest.mark.parametrize("answer", ["allow", "block"])
def test_a_call_the_hook_refused_is_recorded_as_refused_once(engine, monkeypatch, answer):
    engine(answer)
    _engine_answers()
    _hook_records()
    spool.replay()
    _time_passes(monkeypatch)
    spool.replay()
    assert _audit() == ["block"]
    [session] = [item for item in store.all_instances() if item.kind == "session"]
    assert (session.refused, session.too_late) == (1, 0)


def test_the_hooks_record_wins_when_it_comes_before_the_engine_is_done(engine, monkeypatch):
    late = {**_body(), "answer_by": round(time.time() - 1, 3)}
    _answer, judged = events.judge(late)                          # judged, not yet recorded
    events._answered.clear()                                      # as while it was still judging
    _hook_records()
    spool.replay()
    assert late_calls.hold(judged)
    _time_passes(monkeypatch)
    spool.replay()
    assert _audit() == ["block"]


def test_an_answer_given_in_time_that_never_arrived_is_followed_by_the_refusal(engine):
    _engine_answers(late_by=-3.0)                                 # recorded at once: nothing says it will not arrive
    assert _audit() == ["allow"]
    _hook_records()
    _hook_records()                                               # an agent can report one call through two hook forms
    spool.replay()
    assert sorted(_audit()) == ["allow", "block"]


def test_the_hooks_own_allow_after_a_late_stop_is_too_late(engine):
    engine("block")
    _engine_answers()
    _hook_records(decided="allow", late=False)
    spool.replay()
    assert _audit() == [DECISION_TOO_LATE]


@pytest.mark.parametrize("answer, recorded", [("allow", "allow"), ("block", DECISION_TOO_LATE)])
def test_an_engines_late_answer_is_recorded_when_no_hook_record_comes(engine, monkeypatch, answer, recorded):
    engine(answer)
    _engine_answers()
    spool.replay()
    assert _audit() == []                                         # held: what became of it is not known yet
    _time_passes(monkeypatch)
    spool.replay()
    spool.replay()
    assert _audit() == [recorded]


def test_a_hook_that_wrote_its_record_itself_is_not_followed_by_the_engines(engine, monkeypatch):
    """Outside the sandbox the hook writes the audit row from its own process."""
    _engine_answers()
    audit.record_for("claude-code", event="pre_tool_call", workspace="/w/shop",
                     detail={"tool_call_id": "c1", "tool_name": "Bash", "decision": "block"})
    _time_passes(monkeypatch)
    spool.replay()
    assert _audit() == ["block"]


def test_an_answer_well_in_time_is_recorded_at_once(engine):
    engine("block")
    _engine_answers(late_by=-3.0)
    assert _audit() == ["block"]


def test_no_more_than_the_most_calls_are_held(engine, monkeypatch):
    monkeypatch.setattr(late_calls, "MAX_CALLS", 2)
    for call in ("c1", "c2", "c3"):
        _engine_answers(call)
    spool.replay()
    assert (_audit("c1"), _audit("c2"), _audit("c3")) == (["allow"], [], [])   # the oldest is written, never dropped
