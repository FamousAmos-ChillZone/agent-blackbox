"""The engine ends a tool call's check once its hook stopped waiting, and the record still says what became of the call (BB-259).

An agent refused for time asks again. The engine's check of the first call ran on beside the second (LES-380), so on a small
machine the second was refused too. Counted by steps, never timed: a clock on a busy machine proves nothing.
"""

from __future__ import annotations

import os
import threading
import time

import pytest

from plugins.blackbox import agent_hooks, audit, guard
from plugins.blackbox.agent_hooks import observe, tracking
from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.audit import tamper
from plugins.blackbox.agent_hooks.protect import events, judge_here, late_calls, recorder, spool
from plugins.blackbox.agent_hooks.protect.late_calls import unfinished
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
    assert unfinished.settle(5.0)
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
    assert unfinished.settle(5.0)   # what an earlier look asked to be checked for the record


def test_the_check_ends_when_the_hook_stops_waiting(check):
    _given_up(check)
    assert check.steps == check.gives_up_at


def test_a_call_answered_in_time_is_checked_to_its_end(check):
    check.gives_up_at = 0
    assert _asked(check)["decision"] == "block" and check.steps == STEPS


def _finished() -> None:
    """The dashboard looks, the check it asked for is finished, and it looks again."""
    spool.replay()
    assert unfinished.settle(5.0)
    spool.replay()


def test_a_call_refused_unchecked_is_one_refused_row_with_what_its_check_finds(check):
    _given_up(check)
    _hook_notes("block", late=True)
    _finished()
    spool.replay()
    [row] = _rows()
    assert row["detail"]["decision"] == "block" and [found["identifier"] for found in row["findings"]] == [FOUND["identifier"]]
    [session] = [item for item in store.all_instances() if item.kind == "session"]
    assert (session.refused, session.too_late) == (1, 0)


def test_the_check_for_the_record_waits_while_a_hook_waits(check):
    """Beside the agent's next try it would slow that one until it is refused too."""
    _given_up(check)
    _hook_notes("block", late=True)
    with unfinished.answering():
        spool.replay()
        assert not unfinished.settle(0.2) and check.judged == 1
        spool.replay()
        assert _rows() == []   # held, and not recorded without its findings
    _finished()
    assert len(_rows()) == 1 and check.judged == 2


def test_a_hook_that_asks_ends_the_check_for_the_record_which_starts_again(check, monkeypatch):
    _given_up(check)
    _hook_notes("block", late=True)
    asks, reached, before = unfinished.answering(), threading.Event(), check.steps
    real = action_context.still_waited_for

    def a_hook_asks_at_the_fifth_step() -> None:
        if check.steps == before + 5 and not reached.is_set():
            asks.__enter__()
            reached.set()
        real()
    monkeypatch.setattr(action_context, "still_waited_for", a_hook_asks_at_the_fifth_step)
    spool.replay()
    assert reached.wait(5.0) and not unfinished.settle(0.2)
    assert check.steps == before + 5
    asks.__exit__(None, None, None)
    _finished()
    [row] = _rows()
    assert row["findings"] and check.steps == before + 5 + STEPS


def test_where_a_hook_always_waits_the_check_for_the_record_is_finished_all_the_same(check, monkeypatch):
    monkeypatch.setattr(unfinished, "FINISH_WITHIN_SECONDS", 0.05)
    _given_up(check)
    _hook_notes("block", late=True)
    with unfinished.answering():
        _finished()
    [row] = _rows()
    assert row["findings"]


def test_a_check_for_the_record_that_fails_still_leaves_the_refusal(check, monkeypatch):
    _given_up(check)
    _hook_notes("block", late=True)
    monkeypatch.setattr(events, "_verdict", lambda _event: 1 / 0)
    _finished()
    [row] = _rows()
    assert row["detail"]["decision"] == "block"


def test_a_dashboard_that_stops_before_the_check_is_finished_loses_no_refusal(check):
    _given_up(check)
    _hook_notes("block", late=True)
    with unfinished.answering():
        spool.replay()
        waiting.reset()        # the next dashboard knows nothing of the call but the note's copy
        late_calls.reset()
        events._answered.clear()
        spool.replay()
    [row] = _rows()
    assert row["detail"]["decision"] == "block" and row["findings"]


def test_more_calls_than_can_be_held_are_checked_and_recorded_at_once(check, monkeypatch):
    monkeypatch.setattr(late_calls, "MAX_CALLS", 0)
    _given_up(check)
    with unfinished.answering():
        spool.replay()
        [row] = _rows()
    assert row["findings"]


def test_a_question_read_only_after_its_hook_gave_up_costs_one_step_and_is_one_row(check):
    """The engine was busy: the hook refused the call and left its note before the question was read (BB-421)."""
    _hook_notes("block", late=True)
    spool.replay()
    check.gives_up_at = 1
    _given_up(check)
    assert check.steps == 1
    _finished()
    [row] = _rows()
    assert row["detail"]["decision"] == "block" and "not_verified" not in row["detail"]


@pytest.mark.parametrize("decided, recorded", [("block", "block"), ("allow", DECISION_TOO_LATE)])
def test_what_the_hooks_own_check_decided_is_recorded_with_what_was_found(check, decided, recorded):
    _given_up(check)
    _hook_notes(decided, late=False, mode="block")
    _finished()
    [row] = _rows()
    assert row["detail"]["decision"] == recorded and [found["identifier"] for found in row["findings"]] == [FOUND["identifier"]]


def test_a_call_whose_hook_left_no_word_is_checked_and_recorded_once(check, monkeypatch):
    """The hook was killed and the call may have run: what the check finds is still said."""
    _given_up(check)
    spool.replay()
    assert _rows() == []
    _hook_time_is_over(check, monkeypatch)
    _finished()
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


TAMPER = {**FOUND, "identifier": "fileaccess:terminal:blackbox-settings", "category": "fileaccess"}


def test_a_refused_unchecked_call_is_recorded_with_what_its_check_finds(check, monkeypatch):
    """Padded until its check takes too long, a try to change Blackbox's settings is refused: it must still be counted."""
    monkeypatch.setitem(FOUND, "identifier", TAMPER["identifier"])
    monkeypatch.setitem(FOUND, "category", TAMPER["category"])
    _given_up(check)
    _hook_notes("block", late=True)
    spool.replay()
    _hook_time_is_over(check, monkeypatch)
    spool.replay()
    [row] = _rows()
    assert row["detail"]["decision"] == "block"
    assert [found["identifier"] for found in row.get("findings") or []] == [TAMPER["identifier"]] == row["detail"]["blocked"]
    assert tamper.tamper_counts()["self-protection"]["count"] == 1
