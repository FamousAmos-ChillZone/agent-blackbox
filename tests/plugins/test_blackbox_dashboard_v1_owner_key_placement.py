"""Where the owner key's caller is placed (the security review's HIGH on S1, ``dashboard.v1_routes.scope``).

S1 downgrades the owner bearer used from an AI agent's process to that AGENT and records a HIGH finding. It looked
only for the agent among the asker's parents, which a double fork, nohup, ``launchctl submit``, ``open``/``osascript``
through Terminal or ``systemd-run`` detaches. The contracts:

* an asker inside an AI agent's sandbox scope (Linux: the scope survives setsid, a double fork and nohup) holding the
  bearer is that agent, with S1's HIGH finding;
* an asker whose responsible process (macOS: the app that launched it) descends from an agent is that agent, with the
  HIGH finding;
* the person's own program (a pid, its parents read, no agent signal) keeps OWNER and records nothing.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

pytestmark = pytest.mark.browser_pairing

SCOPE = "blackbox-agent-0123456789ab-1f.scope"
READ, CHANGE = "/api/v1/findings", "/api/v1/agents/rescan"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


@pytest.fixture()
def recorded(monkeypatch):
    rows = []
    monkeypatch.setattr(load_blackbox("audit"), "record", lambda **kwargs: rows.append(kwargs))
    return rows


def _owner(v1):
    return {"X-Blackbox-Token": v1.bearer}


def _identifiers(rows):
    return [finding["identifier"] for row in rows for finding in row.get("findings") or ()]


def test_the_bearer_from_inside_an_agents_sandbox_scope_is_that_agent_and_recorded(v1, recorded):
    v1.caller["asker"] = v1.asker(pid=4250, program="/usr/bin/python3", signer="", agent="", read=True, scope=SCOPE)
    change = v1.client.post(CHANGE, json={}, headers=_owner(v1))
    assert change.status_code == 403 and change.json()["error"]["code"] == "agent_cannot_change"
    assert _identifiers(recorded) == ["blackbox-owner-key-from-agent"]


def _responsible_agent_asker(monkeypatch):
    """``agent_hooks.process_asker`` for pid 4251, a detached program whose parents are only launchd, while the
    process macOS holds responsible for it (pid 900) was started by Claude Code (pid 880)."""
    asker = load_blackbox("agent_hooks.observe.asker")
    observe = load_blackbox("agent_hooks.observe")
    chains = {4251: {4251: observe.Proc(4251, 1, 0.0, "/usr/bin/python3 detached.py"), 1: observe.Proc(1, 0, 0.0, "/sbin/launchd")},
              900: {900: observe.Proc(900, 880, 0.0, "/bin/zsh"), 880: observe.Proc(880, 1, 0.0, "/usr/local/bin/claude"),
                    1: observe.Proc(1, 0, 0.0, "/sbin/launchd")}}
    monkeypatch.setattr(observe, "ancestry", lambda pid: chains.get(pid, {}))
    for name, answer in (("responsible_pid", lambda pid: 900), ("process_path", lambda pid: "/usr/bin/python3"),
                         ("browser_signer", lambda pid: ""), ("process_argv", lambda pid: []),
                         ("process_variable", lambda pid, name: ""), ("process_cwd", lambda pid: "/tmp"),
                         ("agent_scope", lambda pid: "not-supported: no agent sandbox scope here")):
        monkeypatch.setattr(asker.platform, name, answer, raising=False)
    return asker.process_asker(4251)


def test_the_bearer_from_a_process_an_agents_app_answers_for_is_that_agent_and_recorded(v1, recorded, monkeypatch):
    v1.caller["asker"] = _responsible_agent_asker(monkeypatch)
    change = v1.client.post(CHANGE, json={}, headers=_owner(v1))
    assert change.status_code == 403 and change.json()["error"]["code"] == "agent_cannot_change"
    assert _identifiers(recorded) == ["blackbox-owner-key-from-agent"]
    assert recorded[0]["detail"]["agent"] == "claude-code"


def test_the_persons_own_program_keeps_owner_and_records_nothing(v1, recorded):
    as_plain_program(v1)
    assert v1.client.get(READ, headers=_owner(v1)).status_code == 200
    assert v1.client.post(CHANGE, json={}, headers=_owner(v1)).status_code not in (401, 403)
    assert _identifiers(recorded) == []
