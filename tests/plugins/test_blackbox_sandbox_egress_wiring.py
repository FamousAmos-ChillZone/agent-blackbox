"""The internet limit is wired to real agents (DEC-142, DEC-157; LOOP-001 cycle 15, N1): the
``internet`` permission, each sandboxed agent's own proxy port from the helper's range, and the
watch plan's ``egress`` list the helper's proxies follow (shields/files/sandbox/permissions/
egress_ports.py, permissions.allowances, sandbox.egress_rules, file-shield watch-plan).

Red on 15d666cdac: no permission named the internet, nothing set ``Allowances.egress_port``, and the
plan carried no ``egress`` list, so the limit was on for no agent.
"""

from __future__ import annotations

import json
import sys

import pytest

from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import egress_ports

MAC = pytest.mark.skipif(sys.platform != "darwin", reason="macOS's internet limit (Linux limits agents its own way)")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    return tmp_path


def _store(home):
    return home / ".hermes" / "blackbox" / "sandbox" / "egress-ports.json"


def test_each_agent_keeps_the_port_it_was_first_given():
    first, second = egress_ports.port_for("codex"), egress_ports.port_for("claude-code")
    assert (first, second) == (egress_ports.FIRST_PORT, egress_ports.FIRST_PORT + 1)
    assert egress_ports.port_for("codex") == first and egress_ports.assigned() == {"codex": first, "claude-code": second}


def test_a_bad_entry_is_dropped_alone_and_a_full_range_gives_no_port(home):
    store = _store(home)
    store.parent.mkdir(parents=True)
    store.write_text(json.dumps({"codex": 47801, "x": "47802", "y": 9700, "z": True, "twin": 47801}), encoding="utf-8")
    assert egress_ports.assigned() == {"codex": 47801}
    store.write_text(json.dumps({f"agent-{n}": egress_ports.FIRST_PORT + n for n in range(egress_ports.PORT_COUNT)}), encoding="utf-8")
    assert egress_ports.port_for("one-more") == 0


@MAC
def test_a_blocked_internet_gives_the_agent_its_port_and_an_allowed_one_none():
    internet = permissions.BY_ID["internet"]
    assert internet.controllable and internet.default is permissions.Mode.BLOCK   # DEC-142's safer default
    settings = permissions.current()
    assert permissions.allowances(settings, "codex", "").egress_port == egress_ports.port_for("codex")
    assert permissions.allowances(settings, "", "").egress_port == 0, "no agent: no port"


@MAC
def test_the_watch_plan_names_each_sandboxed_agents_port():
    mode = files_mode.build(enabled=True, protected=(), sandboxed=("codex", "claude-code"))
    rules = sandbox.egress_rules(mode)
    assert sorted((rule["digest"], rule["port"]) for rule in rules) == sorted(
        (agent, egress_ports.port_for(agent)) for agent in ("codex", "claude-code"))
    assert all(rule["allow"] == [] for rule in rules)
    assert sandbox.egress_rules(files_mode.build(enabled=True, protected=(), sandboxed=())) == []


@MAC
def test_an_agent_past_the_full_range_has_its_internet_closed_never_open(home):
    """BB-048: with every port taken, a blocked internet renders closed, not unlimited."""
    store = _store(home)
    store.parent.mkdir(parents=True)
    store.write_text(json.dumps({f"agent-{n}": egress_ports.FIRST_PORT + n for n in range(egress_ports.PORT_COUNT)}), encoding="utf-8")
    allowed = permissions.allowances(permissions.current(), "one-more", "")
    assert allowed.egress_port == 0 and allowed.internet_closed
    assert not permissions.allowances(permissions.current(), "agent-0", "").internet_closed


def test_ports_of_agents_no_longer_sandboxed_are_released(home):
    """BB-048: a range filled by agents since unchosen empties again; the kept agents keep their ports."""
    for agent in ("codex", "claude-code", "gemini"):
        egress_ports.port_for(agent)
    egress_ports.release(("claude-code",))
    assert egress_ports.assigned() == {"claude-code": egress_ports.FIRST_PORT + 1}
    assert egress_ports.port_for("cursor") == egress_ports.FIRST_PORT
