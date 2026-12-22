"""The Network Shield page on v1 (engine SDK A4, design §20; DEC-298), on the real dashboard app, through Network
Shield's real endpoint dispatch and its real judges of what turns protection down. Contracts:

* every Network Shield route is the OWNER's: an agent is refused each one (users, keys, addresses and programs are the
  person's);
* each read is the shield's endpoint read into its record, keeping what the page shows and nothing else (no key text,
  file path, pid or port of ours);
* while Network Shield is off its live reads answer ``invalid_request`` with the shield's own words (409);
* the writes that turn protection down — approving a key, unblocking an address, accepting a list's new size — are held
  for the person (428) and reach the shield only after the person's confirmation, once; the others apply at once, with
  exactly the body the page sends;
* a freeze is lifted with the organisation's code or the person's own yes; a client never freezes a machine (DEC-275):
  no v1 route freezes one.

The shield's data sources are faked (``monkeypatch.setitem`` on its read and write tables: the real machine's network,
SSH and lists are never read); the dispatch, the approvals judge and the store are real (a temp home).
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

BASE = "/api/v1/shields/network-shield/"
ROUTES = (("GET", "system", None), ("GET", "traffic", None), ("GET", "ssh", None), ("GET", "freeze", None),
          ("GET", "lists", None), ("GET", "remote", None),
          ("POST", "ssh/settings", {"level": "strict"}), ("POST", "ssh/keys/approve", {"fingerprint": "SHA256:x"}),
          ("POST", "ssh/keys/unapprove", {"fingerprint": "SHA256:x"}),
          ("POST", "ssh/keys/remove", {"user": "me", "fingerprint": "SHA256:x"}), ("POST", "freeze/lift", {"by": "local"}),
          ("POST", "lists/accept-size", {"list": "urlhaus"}), ("POST", "remote/settings", {"lock": True}),
          ("POST", "remote/unblock", {"ip": "203.0.113.9"}))
SYSTEM = {"taken_at": 5.0, "cpu": {"percent": 12.5, "cores": [10, 15]}, "memory": {"percent": 40.0, "total": 8},
          "disks": [{"mount": "/", "percent": 61.0, "total": 100}], "uptime_seconds": 3600, "boot_time": 1.0}
CONNECTIONS = {"taken_at": 6.0, "available": True, "reason": "", "rate_in": 100, "rate_out": 50, "local_rate_in": 7,
               "local_rate_out": 8, "processes": [{"pid": 4242, "name": "node", "agent": "Codex", "cpu": 1.0,
                                                   "connections": [{"protocol": "tcp", "remote_ip": "198.51.100.7",
                                                                    "remote_port": 443, "local_port": 51000,
                                                                    "direction": "out", "local": False,
                                                                    "threat": "malware"}]}]}
FREEZE = {"frozen": True, "freeze_id": "f-1", "level": "trusted", "by": "local", "reason": "frozen by the person",
          "trigger": "", "since": 9.0, "auto_release_at": 0, "organisation": "", "in_effect": True}
SSH_VIEW = {"level": "strict", "effective_level": "strict", "levels": ["open", "watch", "strict", "maximum"],
            "organisation": {"name": "Acme", "level": None, "local_entries_allowed": True},
            "approved": [], "local": [{"fingerprint": "SHA256:mine", "public_key": "ssh-ed25519 AAAA"}], "problems": [],
            "unreadable": [{"shown": "an old entry", "why": "unreadable", "text": "SHA256:old"}],
            "inventory": {"keys": [{"user": "me", "fingerprint": "SHA256:k1", "key_type": "ed25519", "comment": "laptop",
                                    "file": "/Users/me/.ssh/authorized_keys", "cert_authority": False,
                                    "approved": False}],
                          "read_at": 1.0, "complete": True, "reason": ""},
            "sessions": [{"direction": "in", "user": "me", "remote_ip": "192.0.2.4", "remote_port": 5000,
                          "local_port": 22, "pid": 99, "started": 1.0, "method": "publickey", "fingerprint": "SHA256:k1",
                          "approved": None, "program": "sshd"}],
            "freeze": FREEZE, "control": {"supported": True, "error": "", "in_effect": True, "fresh": True},
            "refused": None, "events": [{"ts": 3.0, "text": "A key logged in", "kind": "login", "severity": "info"}]}
LISTS = [{"id": "urlhaus", "name": "URLhaus", "names": 1200, "problem": "", "refused": True, "copy_date": "2026-12-20"}]
REMOTE = {"watching": True, "sessions": [], "lock": False, "brute_force": {"enabled": True, "failures": 5,
                                                                            "window_minutes": 10, "block_minutes": 60},
          "blocked": [{"ip": "203.0.113.9", "reason": "failed logins", "until": 0, "at": 2.0}],
          "auto_block": {"in_force": True, "because": ""},
          "failed_logins": [{"ip": "203.0.113.9", "count": 6, "users": ["root"], "last": 4.0}]}
LOCK_ANSWER = {"lock": True, "brute_force": REMOTE["brute_force"], "blocked": []}


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    api = load_blackbox("shields.network.api").API
    sent: list = []

    def writer(name, answer):
        def write(_context, body):
            sent.append((name, dict(body)))
            return answer
        return write

    for name, answer in (("system", SYSTEM), ("connections", CONNECTIONS), ("ssh-access", SSH_VIEW),
                         ("freeze", FREEZE), ("lists", LISTS), ("remote-access", REMOTE)):
        monkeypatch.setitem(api.reads, name, lambda _context, _params, answer=answer: answer)
    for name, answer in (("ssh-settings", SSH_VIEW), ("ssh-key-approve", SSH_VIEW), ("ssh-key-unapprove", SSH_VIEW),
                         ("ssh-key-remove", {"requested": True}), ("unfreeze", {**FREEZE, "frozen": False}),
                         ("list-accept-size", LISTS), ("remote-settings", LOCK_ANSWER),
                         ("unblock-address", LOCK_ANSWER)):
        monkeypatch.setitem(api.writes, name, writer(name, answer))
    app.sent = sent
    return app


def _send(v1, method, path, body=None):
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer}
    return v1.client.get(BASE + path, headers=headers) if method == "GET" else v1.client.post(BASE + path, headers=headers,
                                                                                            json=body)


def test_an_agent_is_refused_every_network_shield_route(v1):
    for method, path, body in ROUTES:
        as_agent(v1)
        answer = v1.client.get(BASE + path) if method == "GET" else v1.client.post(BASE + path, json=body)
        assert answer.status_code == 403, (path, answer.status_code)
    assert v1.sent == []


def test_the_reads_keep_what_the_page_shows_and_nothing_else(v1):
    assert _send(v1, "GET", "system").json() == {"taken_at": 5.0, "cpu_percent": 12.5, "memory_percent": 40.0,
                                                 "disks": [{"mount": "/", "percent": 61.0}], "uptime_seconds": 3600.0}
    assert _send(v1, "GET", "traffic").json() == {
        "taken_at": 6.0, "available": True, "reason": "", "rate_in": 100, "rate_out": 50, "local_rate_in": 7,
        "local_rate_out": 8, "apps": [{"name": "node", "agent": "Codex", "connections": [
            {"remote_ip": "198.51.100.7", "remote_port": 443, "direction": "out", "local": False, "threat": "malware"}]}]}
    assert _send(v1, "GET", "lists").json() == {"items": LISTS, "next_cursor": None}
    remote = _send(v1, "GET", "remote").json()
    assert remote == {"watching": True, "lock": False, "brute_force": REMOTE["brute_force"],
                      "auto_block": {"in_force": True, "because": ""},
                      "blocked": [{"ip": "203.0.113.9", "reason": "failed logins", "until": 0.0}],
                      "failed_logins": [{"ip": "203.0.113.9", "count": 6, "users": ["root"], "last": 4.0}]}


def test_the_ssh_view_is_whole_but_carries_no_key_text_file_or_pid(v1):
    ssh = _send(v1, "GET", "ssh").json()
    assert (ssh["enabled"], ssh["sessions"], ssh["keys_waiting"]) == (True, 1, 1)   # the counts v1 had, unchanged
    assert (ssh["level"], ssh["levels"], ssh["organisation"]) == ("strict", SSH_VIEW["levels"],
                                                                   {"name": "Acme", "level": None})
    assert ssh["keys"] == [{"user": "me", "fingerprint": "SHA256:k1", "key_type": "ed25519", "comment": "laptop",
                            "approved": False, "cert_authority": False}]
    assert ssh["own_approvals"] == ["SHA256:mine"] and ssh["unreadable"] == SSH_VIEW["unreadable"]
    assert ssh["logins"] == [{"direction": "in", "remote_ip": "192.0.2.4", "user": "me", "program": "sshd",
                              "method": "publickey", "approved": None}]
    assert ssh["recent"] == [{"at": 3.0, "text": "A key logged in", "kind": "login"}]
    assert ssh["freeze"] == {"frozen": True, "since": 9.0, "reason": "frozen by the person", "level": "trusted",
                             "organisation": "", "in_effect": True}
    assert ssh["refused"] == "" and ssh["control"] == {"supported": True, "error": "", "in_effect": True, "fresh": True}
    text = _send(v1, "GET", "ssh").text
    assert "authorized_keys" not in text and "AAAA" not in text and '"pid"' not in text


def test_while_the_shield_is_off_a_live_read_keeps_the_shields_words(v1, monkeypatch):
    api = load_blackbox("shields.network.api")
    monkeypatch.setitem(api.API.reads, "connections", api.connections)   # the real endpoint: it asks require_on
    monkeypatch.setattr(api, "require_on", lambda: (_ for _ in ()).throw(api.ShieldApiError(409, "Network Shield is off.")))
    answer = _send(v1, "GET", "traffic")
    assert answer.status_code == 409 and answer.json()["error"] == {**answer.json()["error"], "code": "invalid_request",
                                                                    "message": "Network Shield is off."}


@pytest.mark.parametrize(("path", "body", "name", "sent"), [
    ("ssh/keys/unapprove", {"fingerprint": "SHA256:k1"}, "ssh-key-unapprove", {"fingerprint": "SHA256:k1"}),
    ("ssh/keys/remove", {"user": "me", "fingerprint": "SHA256:k1"}, "ssh-key-remove",
     {"user": "me", "fingerprint": "SHA256:k1"}),
    ("ssh/settings", {"remove_unreadable": ["SHA256:old"]}, "ssh-settings", {"remove_unreadable": ["SHA256:old"]}),
    ("remote/settings", {"lock": True}, "remote-settings", {"lock": True}),
])
def test_a_write_that_does_not_turn_protection_down_applies_at_once_with_the_pages_body(v1, path, body, name, sent):
    answer = _send(v1, "POST", path, body)
    assert answer.status_code == 200, answer.text
    assert v1.sent == [(name, sent)]


@pytest.mark.parametrize(("path", "body", "name", "words"), [
    ("ssh/keys/approve", {"fingerprint": "SHA256:k1", "users": ["me"]}, "ssh-key-approve", "SHA256:k1"),
    ("remote/unblock", {"ip": "203.0.113.9"}, "unblock-address", "203.0.113.9"),
    ("lists/accept-size", {"list": "urlhaus"}, "list-accept-size", ""),
])
def test_a_write_that_turns_protection_down_waits_for_the_person_then_applies_once(v1, path, body, name, words):
    approvals = load_blackbox("approvals")
    held = _send(v1, "POST", path, body)
    assert held.status_code == 428, held.text
    assert words in held.json()["approval"]["summary"] and v1.sent == []   # nothing reached the shield yet
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    done = _send(v1, "POST", path, body)
    assert done.status_code == 200, done.text
    assert [sent_name for sent_name, _ in v1.sent] == [name]


def test_a_freeze_is_lifted_by_code_or_the_persons_yes_and_never_set_by_a_client(v1, monkeypatch):
    freezing = load_blackbox("shields.network.ssh_access.freezing")
    monkeypatch.setattr(freezing, "freeze_state", lambda *_a: freezing.FreezeState(**{**FREEZE, "frozen": False}))
    lifted = _send(v1, "POST", "freeze/lift", {"by": "code", "release_code": "1234-5678"})
    assert lifted.status_code == 200 and lifted.json()["frozen"] is False
    assert v1.sent == [("unfreeze", {"by": "code", "release_code": "1234-5678"})]
    assert _send(v1, "POST", "freeze/lift", {"by": "timer"}).status_code == 400   # the helper's own, never a client's
    routes = load_blackbox("engine.contract.routes").ROUTES
    assert not [route for route in routes if route.changes and route.path.rstrip("/").endswith("/freeze")]
    assert _send(v1, "POST", "freeze", {"level": "trusted"}).status_code in (404, 405)


def test_lifting_a_freeze_in_force_waits_for_the_person(v1, monkeypatch):
    freezing = load_blackbox("shields.network.ssh_access.freezing")
    monkeypatch.setattr(freezing, "freeze_state", lambda *_a: freezing.FreezeState(**FREEZE))
    held = _send(v1, "POST", "freeze/lift", {"by": "local"})
    assert held.status_code == 428 and "Unfreeze" in held.json()["approval"]["summary"] and v1.sent == []


def test_a_held_unfreeze_by_code_never_keeps_the_code_and_applies_with_it_once_confirmed(v1, monkeypatch):
    freezing = load_blackbox("shields.network.ssh_access.freezing")
    approvals = load_blackbox("approvals")
    changes = load_blackbox("engine.changes")
    monkeypatch.setattr(freezing, "freeze_state", lambda *_a: freezing.FreezeState(**FREEZE))
    body = {"by": "code", "release_code": "8217-5530"}
    held = _send(v1, "POST", "freeze/lift", body)
    assert held.status_code == 428 and v1.sent == []
    # WHY a digest check: the store keeps each held body's plain SHA-256, and a short code is guessed back from it
    with_code = approvals.store.body_digest(changes.canonical_body(body))
    assert with_code not in {held.body_sha256 for held in approvals.STORE._held.values()}
    other = _send(v1, "POST", "freeze/lift", {"by": "code", "release_code": "0000-0001"})
    assert other.json()["approval"]["id"] == held.json()["approval"]["id"]   # what is kept does not depend on the code
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    assert _send(v1, "POST", "freeze/lift", body).status_code == 200
    assert v1.sent == [("unfreeze", body)]


def test_the_organisations_signed_release_reaches_the_shield_whole(v1, monkeypatch):
    freezing = load_blackbox("shields.network.ssh_access.freezing")
    monkeypatch.setattr(freezing, "freeze_state", lambda *_a: freezing.FreezeState(**{**FREEZE, "frozen": False}))
    release = {"by": "organisation", "signature_hex": "ab" * 64, "command_id": "c-1", "expires_at": 1767225600,
               "machine_id": "m-1"}
    assert _send(v1, "POST", "freeze/lift", release).status_code == 200
    assert v1.sent == [("unfreeze", release)]
