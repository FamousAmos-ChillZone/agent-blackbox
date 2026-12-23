"""What the companion app's Network Shield screens need from v1 that the page's first move left out (DEC-298: grow
the contract per screen first), on the real dashboard app through Network Shield's real dispatch and judges, with its
data sources faked (``_v1_network``). Contracts, batch 1:

* a freeze says when it lifts by itself (``auto_release_at``; None when it does not, or the machine is not frozen);
* remote access says whether its lock is in force NOW (``lock_active``, as the helper measured it: LES-166), beside
  the saved ``lock``;
* the remote-access settings take the automatic block's rules (failures, window and block minutes): a stricter rule
  applies at once with exactly the shield's body, a looser one waits for the person (Network Shield's own judge);
* every one of these routes stays the owner's (an agent is refused).
"""

from __future__ import annotations

import pytest
from _v1_app import as_agent, as_plain_program
from _v1_network import FREEZE, REMOTE, network_v1

BASE = "/api/v1/shields/network-shield/"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return network_v1(tmp_path, monkeypatch, reads={"freeze": {**FREEZE, "auto_release_at": 1800000000.0},
                                                    "remote-access": {**REMOTE, "lock_active": True}})


def _send(v1, method, path, body=None):
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer}
    return v1.client.get(BASE + path, headers=headers) if method == "GET" else v1.client.post(BASE + path, headers=headers,
                                                                                            json=body)


def test_a_freeze_says_when_it_lifts_by_itself(v1):
    assert _send(v1, "GET", "freeze").json()["auto_release_at"] == 1800000000.0


def test_a_freeze_with_no_automatic_lift_says_none(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch)   # FREEZE: auto_release_at 0
    assert _send(v1, "GET", "freeze").json()["auto_release_at"] is None
    assert _send(v1, "GET", "ssh").json()["freeze"]["auto_release_at"] is None


def test_remote_access_says_whether_its_lock_is_in_force_now(v1):
    remote = _send(v1, "GET", "remote").json()
    assert (remote["lock"], remote["lock_active"]) == (False, True)


def test_a_stricter_automatic_block_applies_at_once_with_the_shields_body(v1):
    answer = _send(v1, "POST", "remote/settings", {"brute_force_failures": 3, "brute_force_window_minutes": 30,
                                                   "brute_force_block_minutes": 120})
    assert answer.status_code == 200, answer.text
    assert v1.sent == [("remote-settings", {"brute_force": {"failures": 3, "window_minutes": 30, "block_minutes": 120}})]


@pytest.mark.parametrize(("body", "words"), [({"brute_force_failures": 10}, "Allow more failed logins"),
                                             ({"brute_force_window_minutes": 5}, "shorter time"),
                                             ({"brute_force_block_minutes": 30}, "for less time")])
def test_a_looser_automatic_block_waits_for_the_person(v1, body, words):
    answer = _send(v1, "POST", "remote/settings", body)
    assert answer.status_code == 428, answer.text
    assert any(words in reason for reason in answer.json()["approval"]["reasons"]) and v1.sent == []


def test_an_agent_is_refused_the_new_fields_routes(v1):
    for method, path in (("GET", "freeze"), ("GET", "remote"), ("POST", "remote/settings")):
        as_agent(v1)
        answer = v1.client.get(BASE + path) if method == "GET" else v1.client.post(BASE + path,
                                                                                   json={"brute_force_failures": 3})
        assert answer.status_code == 403, path
    assert v1.sent == []
