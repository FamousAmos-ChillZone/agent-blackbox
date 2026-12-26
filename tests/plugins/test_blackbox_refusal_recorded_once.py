"""One refusal is recorded once, even when the spool replay runs before the engine stored the hook's key (BB-421).

A RED test to build the fix on. With no fix it fails: the refusal lands as both the engine's answer and the
hook's note, because late_calls.signed() reads None (the key is not stored until the engine's answer_event runs asked),
so the note is treated as unsigned and spool._record_due records the engine's held answer in addition.
"""

from __future__ import annotations

import os
import time

import pytest

from plugins.blackbox import agent_hooks, audit, guard
from plugins.blackbox.agent_hooks import observe, tracking
from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.agent_hooks.protect import events, judge_here, late_calls, recorder, spool

KEY = "5f" * 16
VERDICTS = {"allow": {"findings": [], "blocked": [], "decision": "", "message": ""}}


@pytest.fixture(autouse=True)
def engine(monkeypatch, tmp_path):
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
    monkeypatch.setattr(guard, "tool_call_verdict", lambda **_: {k: (list(v) if isinstance(v, list) else v) for k, v in VERDICTS["allow"].items()})
    monkeypatch.setattr(events, "_from_sender", lambda event, sender: (event, ""))
    yield
    recorder.settle(5.0)
    store.reset()
    late_calls.reset()


def _body(call="c1"):
    return {"agent": "claude-code", "event": "pre_tool", "session": "s1", "cwd": "/w/shop", "sandboxed": True, "tool_name": "Bash",
            "args": {"command": "echo hello"}, "tool_call_id": call, "text": "", "pid": os.getpid(), "note_key": KEY}


def _audit(call="c1"):
    assert recorder.settle(5.0)
    rows = [r for r in audit.read_audit(limit=200) if (r.get("detail") or {}).get("tool_call_id") == call]
    return [r["detail"]["decision"] for r in rows if r["event"] == "pre_tool_call"]


def test_signed_note_replayed_before_the_engine_stored_its_key(monkeypatch):
    # The hook's own SIGNED note is spooled and replayed BEFORE the engine's answer_event stored the key (asked).
    assert judge_here._spooled(str(spool.folder()), _body(), "block", True, "")
    spool.replay()                                                     # recorded here; the key is not stored yet
    # Now the engine's late answer arrives (stores the key, holds the answer).
    events.answer_event({**_body(), "answer_by": round(time.time() - 1, 3)}, sender=object())
    assert recorder.settle(5.0)
    now = time.time()
    monkeypatch.setattr(late_calls.time, "time", lambda: now + late_calls.SETTLE_SECONDS + 5)
    spool.replay()
    assert _audit() == ["block"], f"one refusal recorded as {_audit()}"
