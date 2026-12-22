"""The sandbox permissions card on v1 (engine SDK A2 F2, design §19; DEC-298, DEC-302), on the real dashboard app with
File Shield's real endpoints, the real approvals judge and the real store. Contracts:

* every card route is the OWNER's: an agent is refused each one;
* the catalogue carries EVERYTHING the card (and the security page, through the card's read) draws — each list, entry
  for entry, as File Shield's own ``permissions`` view gives it with the same context: the card moves whole;
* ``restart_needed`` comes from the agent tracker's sandboxed runs (never empty for want of them) and carries no pid;
* a scope File Shield refuses (an unknown agent) keeps its words;
* removing a block rule and accepting an open place wait for the person (428) and apply once after the confirmation;
  each applied change answers the card;
* stopping an agent for its restart waits for the person, then stops exactly that run.

``sandbox.sync`` is faked (it writes launchers and shell startup files), as are the tracker's sandboxed runs and the
stop itself (a real process). The settings writes are real (a temp home).
"""

from __future__ import annotations

import pytest

from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

CARD = "/api/v1/permissions/catalogue"
WRITES = (("/api/v1/permissions/clear", {"permission": "docker"}),
          ("/api/v1/permissions/folders/clear", {"path": "~/Secrets"}),
          ("/api/v1/permissions/open-places", {"path": "/srv/shared"}),
          ("/api/v1/permissions/open-places/clear", {"path": "/srv/shared"}),
          ("/api/v1/permissions/restart-needed/stop", {"instance": "codex:1"}))
#: Every list of File Shield's view the card or the security page draws, and the field that names each entry.
LISTS = {"permissions": "id", "rules": "permission", "folders": "path", "unread": "id", "open_places": "path",
         "not_closed": "path", "restart_needed": "instance", "always_on": "name", "always_blocked": "name",
         "never": "name", "not_controllable": "name", "scope_agents": "id"}


class _Run:
    def __init__(self, agent, instance, pid, profile):
        self.agent, self.instance, self.pid, self.profile = agent, instance, pid, profile


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    sandbox = load_blackbox("shields.files.sandbox")
    monkeypatch.setattr(sandbox, "sync", lambda *_a: {})
    runs = [_Run("codex", "codex:1", 4242, "/x.sb#1")]
    monkeypatch.setattr(load_blackbox("agent_hooks").owners, "sandboxed_runs", lambda: list(runs))
    monkeypatch.setattr(sandbox, "stale_runs", lambda seen: [run for run in seen if run.instance == "codex:1"])
    app.stopped = []
    monkeypatch.setattr(sandbox, "stop_run", lambda run: app.stopped.append(run.instance) or True)
    return app


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _post(v1, path, body):
    return v1.client.post(path, headers=_owner(v1), json=body)


def _card(v1, query=""):
    return v1.client.get(CARD + query, headers=_owner(v1))


def _shield_view():
    """File Shield's own ``permissions`` view, read with the same sandboxed runs the engine hands in."""
    return load_blackbox("shields").card_view(runs=load_blackbox("engine.facade")._sandboxed_runs)


def test_an_agent_is_refused_every_card_route(v1):
    as_agent(v1)
    assert v1.client.get(CARD).status_code == 403
    for path, body in WRITES:
        as_agent(v1)
        assert v1.client.post(path, json=body).status_code == 403, path
    assert v1.stopped == []


def test_the_catalogue_carries_every_list_the_card_draws_entry_for_entry(v1):
    load_blackbox("shields").front.call_api(   # a folder rule, so the folders list is not empty
        "file-shield", "POST", "folder-set", load_blackbox("shields").front.quiet_context(),
        {"path": "~/Secrets", "access": "none", "agent": "codex"})
    card, view = _card(v1).json(), _shield_view()
    for name, key in LISTS.items():
        assert [row[key] for row in card[name]] == [row[key] for row in view.get(name) or ()], name
    assert card["permissions"] and card["always_blocked"] and card["never"] and card["scope_agents"]
    first, shown = card["permissions"][0], view["permissions"][0]
    assert {field: first[field] for field in ("unlocks", "when_blocked", "cost", "default", "mode", "applies",
                                              "applies_line", "controllable", "set_here")} == \
        {field: shown[field] for field in ("unlocks", "when_blocked", "cost", "default", "mode", "applies",
                                           "applies_line", "controllable", "set_here")}
    assert card["folders"] == [{"path": "~/Secrets", "access": "none", "agent": "codex", "project": "",
                                "path_shown": "", "project_shown": ""}]
    assert (card["loosening_note"], card["scope_words"]) == (view["loosening_note"], view["scope"]["words"])


def test_the_agents_waiting_for_a_restart_come_from_the_tracker_and_carry_no_pid(v1):
    (waiting,) = _card(v1).json()["restart_needed"]
    assert (waiting["instance"], waiting["agent"]) == ("codex:1", "codex") and waiting["note"]
    assert "pid" not in waiting and "4242" not in str(waiting)


def test_a_scope_file_shield_refuses_keeps_its_words(v1):
    refused = _card(v1, "?agent=not-an-agent")
    assert refused.status_code == 400 and refused.json()["error"]["code"] == "invalid_request"
    assert refused.json()["error"]["message"]
    scoped = _card(v1, "?agent=codex").json()
    assert scoped["scope_agent"] == "codex" and scoped["scope_words"]


def test_removing_a_block_rule_waits_for_the_person_then_applies_once_and_answers_the_card(v1):
    approvals = load_blackbox("approvals")
    tighter = _post(v1, "/api/v1/permissions", {"capability": "docker", "mode": "block", "agents": ["codex"]})
    assert tighter.status_code == 200
    rule = {"permission": "docker", "agent": "codex"}
    held = _post(v1, "/api/v1/permissions/clear", rule)
    assert held.status_code == 428 and held.json()["approval"]["state"] == "waiting"
    assert ("docker", "codex") in {(row["permission"], row["agent"]) for row in _card(v1).json()["rules"]}
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    done = _post(v1, "/api/v1/permissions/clear", rule)
    assert done.status_code == 200 and "permissions" in done.json(), done.json()
    assert ("docker", "codex") not in {(row["permission"], row["agent"]) for row in done.json()["rules"]}


def test_accepting_an_open_place_waits_for_the_person_and_stopping_for_a_restart_stops_that_run(v1):
    approvals = load_blackbox("approvals")
    held = _post(v1, "/api/v1/permissions/open-places", {"path": "/srv/shared"})
    assert held.status_code == 428
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    accepted = _post(v1, "/api/v1/permissions/open-places", {"path": "/srv/shared"})
    assert accepted.status_code == 200 and [row["path"] for row in accepted.json()["open_places"]] == ["/srv/shared"]
    cleared = _post(v1, "/api/v1/permissions/open-places/clear", {"path": "/srv/shared"})
    assert cleared.status_code == 200 and cleared.json()["open_places"] == []   # closing it again: a tightening
    stop = _post(v1, "/api/v1/permissions/restart-needed/stop", {"instance": "codex:1"})
    assert stop.status_code == 428 and v1.stopped == []   # the person confirms it first
    assert approvals.STORE.approve_confirmed(stop.json()["approval"]["id"])
    assert _post(v1, "/api/v1/permissions/restart-needed/stop", {"instance": "codex:1"}).status_code == 200
    assert v1.stopped == ["codex:1"]
