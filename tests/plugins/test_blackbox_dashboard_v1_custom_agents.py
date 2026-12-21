"""A developer's own agent on ``/api/v1/check`` (engine SDK P7, server side; ``engine/custom_agents.py``): the label
``custom:<name>`` binds to the program that first used it.

Contracts:
- the owner's first use registers the name to its program; the same program is judged as ``custom:<name>``;
- another program under a bound name is refused 403 ``agent_not_trusted`` and recorded HIGH, until the person
  re-trusts it (``forget``), after which the next owner use binds it again;
- a label is always ``custom:<lowercase name>``: a catalogue id or any other spelling is refused 400;
- an agent's process is judged as its own agent: its label is ignored and it registers nothing;
- an unidentified program may use a name bound to its own program and never registers one;
- an owner whose program could not be named binds nothing (403 ``caller_unverified``); an owner whose ancestry could
  not be read (P1) registers nothing either, but may use a name bound to its own program.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, build_v1

CHECK = {"tool": "bash", "args": {"command": "ls"}}


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    built = build_v1(tmp_path, monkeypatch)
    judged = []

    def fake(tool_name="", args=None, cwd="", agent="", **_):
        judged.append(agent)
        return {"findings": [], "blocked": [], "decision": "", "message": "", "notes": []}

    monkeypatch.setattr(load_blackbox("guard"), "tool_call_verdict", fake)
    built.judged = judged
    return built


def _from(v1, program, *, owner=True, pid=4243):
    v1.caller["asker"] = v1.asker(pid=pid, program=program, signer="", agent="", read=True)
    return {"X-Blackbox-Token": v1.bearer} if owner else {}


def _check(v1, headers, label):
    return v1.client.post("/api/v1/check", headers=headers, json={**CHECK, "agent": label})


def test_the_owner_binds_a_name_on_first_use_and_another_program_is_not_trusted(v1):
    custom = load_blackbox("engine.custom_agents")
    audit = load_blackbox("audit")
    assert _check(v1, _from(v1, "/opt/bot/run"), "custom:my-bot").status_code == 200
    assert _check(v1, _from(v1, "/opt/bot/run"), "custom:my-bot").status_code == 200
    assert v1.judged == ["custom:my-bot", "custom:my-bot"]
    other = _check(v1, _from(v1, "/tmp/impostor"), "custom:my-bot")
    assert other.status_code == 403 and other.json()["error"]["code"] == "agent_not_trusted" and len(v1.judged) == 2
    assert any(row.get("identifier") == "blackbox-custom-agent-other-program" for row in audit.read_findings(limit=20))
    assert custom.forget("my-bot") and _check(v1, _from(v1, "/tmp/impostor"), "custom:my-bot").status_code == 200


@pytest.mark.parametrize("label", ["claude-code", "custom:Claude Code", "custom:", "custom:" + "a" * 49, "Custom:bot"])
def test_a_label_is_always_custom_and_a_lowercase_name(v1, label):
    answer = _check(v1, _from(v1, "/opt/bot/run"), label)
    assert answer.status_code == 400 and answer.json()["error"]["code"] == "invalid_request" and v1.judged == []


def test_an_agent_is_judged_as_itself_and_registers_nothing(v1):
    custom = load_blackbox("engine.custom_agents")
    as_agent(v1, "codex")
    assert _check(v1, {}, "custom:my-bot").status_code == 200 and v1.judged == ["codex"]
    assert not (v1.home / custom.FILE).exists()


def test_an_unidentified_program_uses_only_a_name_bound_to_it_and_registers_none(v1):
    refused = _check(v1, _from(v1, "/opt/bot/run", owner=False), "custom:my-bot")
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "agent_not_trusted"
    assert _check(v1, _from(v1, "/opt/bot/run"), "custom:my-bot").status_code == 200   # the owner registers it
    assert _check(v1, _from(v1, "/opt/bot/run", owner=False), "custom:my-bot").status_code == 200
    assert v1.judged == ["custom:my-bot", "custom:my-bot"]


def test_a_program_that_could_not_be_named_binds_nothing(v1):
    custom = load_blackbox("engine.custom_agents")
    answer = _check(v1, _from(v1, "", pid=0), "custom:my-bot")
    assert answer.status_code == 403 and answer.json()["error"]["code"] == "caller_unverified"
    assert not (v1.home / custom.FILE).exists()


def test_an_owner_whose_ancestry_could_not_be_read_registers_nothing(v1):
    v1.caller["asker"] = v1.asker(pid=4243, program="/opt/bot/run", signer="", agent="", read=False)
    unread = {"X-Blackbox-Token": v1.bearer}
    assert _check(v1, unread, "custom:my-bot").json()["error"]["code"] == "agent_not_trusted"
    assert _check(v1, _from(v1, "/opt/bot/run"), "custom:my-bot").status_code == 200   # registered, ancestry read
    v1.caller["asker"] = v1.asker(pid=4243, program="/opt/bot/run", signer="", agent="", read=False)
    assert _check(v1, unread, "custom:my-bot").status_code == 200   # its own bound name: it may use it
