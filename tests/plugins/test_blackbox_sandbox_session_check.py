"""At each agent session start, the DASHBOARD (outside every sandbox) asks the operating system whether the agent's
process really runs inside Blackbox's sandbox (DEC-265's guard; security review, section H3).

* one shared answer type for every OS (``platform.sandbox_check.SandboxCheck``): SANDBOXED, NOT_SANDBOXED or
  COULD_NOT_TELL, and only SANDBOXED counts as sandboxed (LES-159); an OS without its half answers COULD_NOT_TELL
  (LES-160), never a pass;
* the process asked is the one holding the hook event's connection (``who_asks``), never a pid a body names; a hook
  inside the sandbox could not ask (it would get COULD_NOT_TELL), so the check runs in the dashboard;
* for an agent the person sandboxes: NOT_SANDBOXED is recorded HIGH, COULD_NOT_TELL medium; in Block mode either
  refuses that session's tool calls (the agent is told to start again from a new terminal); in Audit it is recorded
  only; an agent the person does not sandbox is not checked.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.dashboard.shields_routes import api_routes
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import alerts, changes, sandbox
from plugins.blackbox.shields.files.sandbox import platform, session_check
from plugins.blackbox.shields.files.sandbox.platform import sandbox_check
from plugins.blackbox.shields.files.sandbox.platform.sandbox_check import SandboxCheck


@pytest.fixture(autouse=True)
def entry(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    monkeypatch.setattr(sandbox.platform, "unavailable", lambda: None)
    state = {"mode": "block", "shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    changes.reset()
    session_check.reset()
    yield state
    session_check.reset()
    changes.reset()


@pytest.fixture
def answer(monkeypatch):
    asked: list[int] = []
    result = {"value": SandboxCheck.SANDBOXED}

    def ask(pid, reference_pid=None):
        asked.append(pid)
        return result["value"]
    monkeypatch.setattr(platform, "process_is_sandboxed", ask)
    return result, asked


def test_only_sandboxed_counts_and_an_os_without_its_half_could_not_tell():
    assert [each.sandboxed for each in SandboxCheck] == [True, False, False]
    assert sandbox_check.not_told(4242) is SandboxCheck.COULD_NOT_TELL
    assert callable(platform.process_is_sandboxed)


def test_a_sandboxed_session_is_left_alone(answer):
    _result, asked = answer
    assert session_check.check("claude-code", "s-1", 4242) is SandboxCheck.SANDBOXED and asked == [4242]
    assert session_check.refusal("claude-code", "s-1") is None and session_check.records() == []


@pytest.mark.parametrize("value, severity", [(SandboxCheck.NOT_SANDBOXED, "high"), (SandboxCheck.COULD_NOT_TELL, "medium")])
def test_a_session_outside_or_unproven_is_recorded_and_refused_in_block(answer, entry, value, severity):
    answer[0]["value"] = value
    assert session_check.check("claude-code", "s-1", 4242) is value
    [alert] = [each for each in alerts.alerts() if each["kind"] == "agent-outside-sandbox"]
    assert alert["severity"] == severity and alert["agent"] == "claude-code"
    finding = session_check.refusal("claude-code", "s-1")
    assert finding is not None and "new terminal" in finding["advice"]
    assert session_check.refusal("claude-code", "s-2") is None          # another session of the agent
    entry["mode"] = "audit"
    assert session_check.refusal("claude-code", "s-1") is None          # Audit: recorded only


def test_no_process_named_could_not_tell_without_asking(answer):
    _result, asked = answer
    assert session_check.check("claude-code", "s-1", 0) is SandboxCheck.COULD_NOT_TELL and asked == []


def test_an_agent_the_person_does_not_sandbox_is_not_checked(answer):
    _result, asked = answer
    assert session_check.check("codex", "s-1", 4242) is None and asked == []


def test_the_dashboard_asks_about_the_process_holding_the_hook_events_connection(answer, monkeypatch):
    _result, asked = answer
    monkeypatch.setattr(sandbox, "guard_path_block", lambda: None)
    monkeypatch.setattr(agent_hooks, "who_asks", lambda port, server: agent_hooks.Asker(5151, "/x/runner", "", "claude-code"))
    api_routes._guard_at_session_start("claude-code", "s-1", agent_hooks.Sender(50001, 9700))
    assert asked == [5151]


def test_a_refused_session_s_tool_call_is_blocked_by_the_hook_judge(monkeypatch):
    from plugins.blackbox.agent_hooks.protect import events, runner
    finding = {"identifier": "agent-outside-sandbox", "category": "fileaccess", "severity": "high", "title": "t",
               "matched": "agent-outside-sandbox", "advice": "Start it again from a new terminal.", "fields": {}}
    monkeypatch.setattr(events, "_session_refusal", lambda agent, session: finding if session == "s-out" else None)
    payload = {"session_id": "s-out", "cwd": "/tmp", "hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": "ls"}, "tool_use_id": "t1"}
    events._answered.clear()
    answer = events._verdict(events.validate(runner.summary("claude-code", "pre_tool", payload)))
    assert answer["decision"] == "block" and "new terminal" in answer["message"]
