"""The engine ends a tool call's check once its hook stopped waiting, and the record still says what became of the call (BB-259).

An agent refused for time asks again. The engine's check of the first call ran on beside the second (LES-380), so on a small
machine the second was refused too. Counted by steps, never timed: a clock on a busy machine proves nothing.
"""

from __future__ import annotations

import os
import time

import pytest

from plugins.blackbox import agent_hooks, audit, guard
from plugins.blackbox.agent_hooks import observe, tracking
from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.agent_hooks.protect import events, judge_here, late_calls, recorder, spool
from plugins.blackbox.agent_hooks.protect.spool import waiting
from plugins.blackbox.detection.command_line import unread
from plugins.blackbox.kernel import action_context
from plugins.blackbox.kernel.agent_hosts import DECISION_TOO_LATE

KEY = "5f" * 16
STEPS = 500
FOUND = {"identifier": "escalation:terminal:x", "category": "escalation", "severity": "critical", "title": "t", "evidence": "e", "source": "public"}


class Check:
    """A check of :data:`STEPS` steps; the hook stops waiting while step ``gives_up_at`` runs."""

    def __init__(self, monkeypatch) -> None:
        self.now, self.steps, self.judged, self.gives_up_at, self.answer = time.time(), 0, 0, 10, "block"
        monkeypatch.setattr(action_context.time, "time", lambda: self.now)
        monkeypatch.setattr(guard, "tool_call_verdict", self)

    def __call__(self, **_call) -> dict:
        self.judged += 1

        @unread.once_a_judgement()
        def step(at: int) -> int:
            self.steps += 1
            self.now += 10.0 if self.steps == self.gives_up_at else 0.0
            return at

        def look(_tool, _args) -> list:
            for at in range(STEPS):
                step(at)
            return []
        assert unread.run_call_check("a long check", look, "terminal", {}) == []   # isolated, as every check is
        blocked = self.answer == "block"
        return {"findings": [FOUND] if blocked else [], "blocked": [FOUND["identifier"]] if blocked else [],
                "decision": "block" if blocked else "", "message": "Blocked." if blocked else "", "notes": []}


@pytest.fixture
def check(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    store.reset()
    events._answered.clear()
    late_calls.reset()
    waiting.reset()
    monkeypatch.setattr(observe.platform, "process_table", lambda: "")
    monkeypatch.setattr(observe.platform, "process_ancestry", lambda pid, limit: [])
    monkeypatch.setattr(agent_hooks, "_home", lambda: tmp_path)
    tracking._seen.update(at=0.0, table={}, running=[], pids=frozenset(), new_profiles=False)
    monkeypatch.setattr(events, "_from_sender", lambda event, sender: (event, ""))   # the agent's own hook (proven elsewhere)
    yield Check(monkeypatch)
    recorder.settle(5.0)
    store.reset()
    late_calls.reset()
    waiting.reset()


def _body(**fields) -> dict:
    return {"agent": "claude-code", "event": "pre_tool", "session": "s1", "cwd": "/w/shop", "sandboxed": True, "tool_name": "Bash",
            "args": {"command": "./run.sh"}, "tool_call_id": "c1", "text": "", "pid": os.getpid(), "note_key": KEY, **fields}


def _asked(check, **fields) -> dict:
    return events.answer_event({**_body(**fields), "answer_by": round(check.now + 4, 3)}, sender=object())


def _given_up(check) -> None:
    with pytest.raises(agent_hooks.NotAnswered):   # never an "allow", should the answer still reach the hook
        _asked(check)
    assert recorder.settle(5.0)


def _hook_notes(decided: str, late: bool, mode: str = "") -> None:
    assert judge_here._spooled(str(spool.folder()), _body(), decided, late, mode)


def _rows() -> list[dict]:
    assert recorder.settle(5.0)
    return [row for row in audit.read_audit(limit=200) if row["event"] == "pre_tool_call"]


def _hook_time_is_over(check, monkeypatch) -> None:
    later = check.now + late_calls.SETTLE_SECONDS + 10
    monkeypatch.setattr(late_calls.time, "time", lambda: later)


def test_the_check_ends_when_the_hook_stops_waiting(check):
    _given_up(check)
    assert check.steps == check.gives_up_at


def test_a_call_answered_in_time_is_checked_to_its_end(check):
    check.gives_up_at = 0
    assert _asked(check)["decision"] == "block" and check.steps == STEPS


def test_refused_unchecked_is_recorded_as_that_and_not_checked_again(check):
    """Checked again for the record, the call would cost its whole time beside the agent's next try."""
    _given_up(check)
    _hook_notes("block", late=True)
    spool.replay()
    [row] = _rows()
    assert row["detail"]["decision"] == "block" and check.judged == 1
    [session] = [item for item in store.all_instances() if item.kind == "session"]
    assert (session.refused, session.too_late) == (1, 0)


def test_a_question_read_only_after_its_hook_gave_up_costs_one_step_and_is_one_row(check):
    """The engine was busy: the hook refused the call and left its note before the question was read (BB-421)."""
    _hook_notes("block", late=True)
    spool.replay()
    check.gives_up_at = 1
    _given_up(check)
    spool.replay()
    [row] = _rows()
    assert row["detail"]["decision"] == "block" and "not_verified" not in row["detail"] and check.steps == 1


@pytest.mark.parametrize("decided, recorded", [("block", "block"), ("allow", DECISION_TOO_LATE)])
def test_what_the_hooks_own_check_decided_is_recorded_with_what_was_found(check, decided, recorded):
    _given_up(check)
    _hook_notes(decided, late=False, mode="block")
    spool.replay()
    [row] = _rows()
    assert row["detail"]["decision"] == recorded and [found["identifier"] for found in row["findings"]] == [FOUND["identifier"]]


def test_a_call_whose_hook_left_no_word_is_checked_and_recorded_once(check, monkeypatch):
    """The hook was killed and the call may have run: what the check finds is still said."""
    _given_up(check)
    spool.replay()
    assert _rows() == []
    _hook_time_is_over(check, monkeypatch)
    spool.replay()
    spool.replay()
    [row] = _rows()
    assert row["detail"]["decision"] == DECISION_TOO_LATE and row["findings"]


@pytest.mark.parametrize("fields", [{"tool_call_id": ""}, {"event": "post_tool", "text": "out"}])
def test_an_event_no_note_can_be_matched_to_or_that_stops_nothing_is_checked_to_its_end(check, monkeypatch, fields):
    monkeypatch.setattr(guard, "text_verdict", lambda *_a, **_k: check())
    _asked(check, **fields)
    assert check.steps == STEPS


def test_the_real_checks_end_too(check, monkeypatch, tmp_path):
    """The guard itself, on a script that runs others: it stops part way, and its isolation takes that for no fault."""
    monkeypatch.undo()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "run.sh").write_text("#!/usr/bin/env bash\n" + "".join(f"mkdir -p out/{at} && cp a{at} out/{at}/\n" for at in range(20)), encoding="utf-8")
    asked, real = [], action_context.still_waited_for
    monkeypatch.setattr(action_context, "still_waited_for", lambda: (asked.append(1), real()))
    judge = lambda: guard.tool_call_verdict(tool_name="terminal", args={"command": "bash run.sh"}, cwd=str(tmp_path), agent="claude-code")
    assert judge()["decision"] == ""
    whole = len(asked)
    assert whole > 200
    asked.clear()
    until = time.time() + 1000
    monkeypatch.setattr(action_context.time, "time", lambda: until + (len(asked) >= whole // 2) - 0.5)
    with pytest.raises(action_context.NobodyWaits), action_context.waited_for(until):
        judge()
    assert len(asked) == whole // 2
