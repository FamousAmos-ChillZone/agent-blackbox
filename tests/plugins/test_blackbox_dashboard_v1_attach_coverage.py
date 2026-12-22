"""The agents screen's coverage bar through v1: the agents Blackbox does not protect, "protect every agent, now and
later", and the auto-attach switch (engine SDK M2; DEC-298).

The bar reads ``/api/agent-coverage`` and posts ``/api/agent-coverage/protect-all`` (``attach.coverage``), and the
switch is saved through ``/api/settings``; v1 had none of them (misc/proposals/engine-sdk-agents-screen-map.md,
items 5 and 7). Contracts, on the real attach code over a fake home (a main Hermes home and one profile):
- ``agents.attach_coverage`` (owner only): ``auto_attach`` (None while the settings are not read, never "off"), each
  agent Blackbox does not protect that the person did NOT switch off, with its label, and the recent automatic
  protections;
- ``agents.protect_all``: saves ``auto_attach`` on and protects every agent found now (one switched off stays off),
  answering how many it protected and every error, never a silent half;
- ``settings``: carries ``auto_attach``; turning it on applies at once, turning it off waits for the person (it is a
  protecting switch).
Red on e8e14ac729.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

try:
    import hermes_yaml as yaml  # Hermes 0.21.7+
except ImportError:  # older Hermes
    import yaml


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A fake home: the main Hermes home (protected) and one profile (not), and the real v1 app."""
    home = tmp_path / "home"
    main = home / ".hermes"
    (main / "profiles" / "work").mkdir(parents=True)
    (main / "config.yaml").write_text(yaml.safe_dump({"plugins": {"enabled": []}}), encoding="utf-8")
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    monkeypatch.setenv("HERMES_HOME", str(main))
    monkeypatch.delenv("BLACKBOX_AUTO_ATTACH", raising=False)
    v1 = build_v1(tmp_path, monkeypatch)
    load_blackbox("attach").attach_hermes(main)
    return v1, main


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def test_the_owner_reads_the_agents_blackbox_does_not_protect(machine):
    v1, _main = machine
    view = v1.client.get("/api/v1/agents/attach-coverage", headers=_owner(v1)).json()
    assert view["auto_attach"] is False
    assert [(agent["kind"], agent["label"]) for agent in view["unprotected"]] == [("hermes", "Hermes · work")]
    assert view["recent"] == []
    as_agent(v1)
    assert v1.client.get("/api/v1/agents/attach-coverage").status_code == 403


def test_protect_all_saves_the_yes_and_protects_every_agent_found_now(machine):
    v1, _main = machine
    answer = v1.client.post("/api/v1/agents/protect-all", headers=_owner(v1), json={})
    assert answer.status_code == 200, answer.text
    assert answer.json()["protected"] >= 1 and answer.json()["errors"] == []
    view = v1.client.get("/api/v1/agents/attach-coverage", headers=_owner(v1)).json()
    assert view["auto_attach"] is True and view["unprotected"] == []


def test_the_auto_attach_switch_turns_on_at_once_and_off_only_with_the_person(machine):
    v1, _main = machine
    assert v1.client.get("/api/v1/settings", headers=_owner(v1)).json()["auto_attach"] is False
    on = v1.client.post("/api/v1/settings", headers=_owner(v1), json={"auto_attach": True})
    assert on.status_code == 200 and on.json()["auto_attach"] is True
    off = v1.client.post("/api/v1/settings", headers=_owner(v1), json={"auto_attach": False})
    assert off.status_code == 428, off.text   # held: protecting new agents is a protecting switch
    assert v1.client.get("/api/v1/settings", headers=_owner(v1)).json()["auto_attach"] is True
