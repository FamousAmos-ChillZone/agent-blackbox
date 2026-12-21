"""``/api/v1`` permissions, asks and held changes on the real dashboard app, judged by the real approvals judge and
held in the real store (engine SDK P4b; ``engine/asks.py``, ``engine/changes.py``, ``v1_routes/change_handlers.py``).

Contracts:
- a tightening change applies at once; a loosening one answers 428 with an Approval held in ``approvals.STORE``
  (the dashboard's one store, so the person confirms it in the same dialogs). ``approvals.get`` reads it waiting,
  then approved; the SAME change sent again applies ONCE, and a third send is held again;
- a body that is not its record (an unknown field, a value the record does not allow) is refused 400
  ``invalid_request`` with words, and nothing is applied;
- an agent sees only its own permissions and asks; its ask names the process from the connection (a ``pid`` in the
  body is refused), and a capability that is not on "ask" answers 400, never a fake ask;
- the answer ``deny`` applies at once as the shield's ``keep-blocked``; ``once`` is held like any loosening;
- a refused held change reads ``denied``; a gone one ``expired``.
The shield writes are faked (they would sync agent homes); the judge and the store are real.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _fake_writes(monkeypatch):
    shields = load_blackbox("shields")
    written = []
    monkeypatch.setattr(shields, "set_permission", lambda body: written.append(("set", dict(body))) or {"ok": True})
    monkeypatch.setattr(shields, "answer_permission", lambda body: written.append(("answer", dict(body))) or {"ok": True})
    return written


def test_a_tightening_applies_and_a_loosening_is_held_until_approved_then_applies_once(v1, monkeypatch):
    written, approvals = _fake_writes(monkeypatch), load_blackbox("approvals")
    headers = _owner(v1)
    tighter = v1.client.post("/api/v1/permissions", headers=headers,
                             json={"capability": "docker", "mode": "block", "agents": ["codex"]})
    assert tighter.status_code == 200 and tighter.json()["items"] == [
        {"capability": "docker", "mode": "block", "agent": "codex", "project": None}]
    looser = {"capability": "docker", "mode": "allow", "agents": ["codex"]}
    held = v1.client.post("/api/v1/permissions", headers=headers, json=looser)
    assert held.status_code == 428 and held.json()["approval"]["state"] == "waiting"
    approval_id = held.json()["approval"]["id"]
    assert approval_id in {each.id for each in approvals.STORE.waiting()}
    assert [row["id"] for row in v1.client.get("/api/v1/approvals", headers=headers).json()["items"]] == [approval_id]
    assert written == [("set", {"permission": "docker", "mode": "block", "agents": ["codex"]})]
    assert approvals.STORE.approve_confirmed(approval_id)   # the person confirmed it with their password
    assert v1.client.get(f"/api/v1/approvals/{approval_id}", headers=headers).json()["state"] == "approved"
    assert v1.client.post("/api/v1/permissions", headers=headers, json=looser).status_code == 200
    assert written[-1] == ("set", {"permission": "docker", "mode": "allow", "agents": ["codex"]})
    assert v1.client.post("/api/v1/permissions", headers=headers, json=looser).status_code == 428   # used once
    assert v1.client.get(f"/api/v1/approvals/{approval_id}", headers=headers).json()["state"] == "expired"


def test_a_body_that_is_not_its_record_is_refused_and_nothing_applies(v1, monkeypatch):
    written = _fake_writes(monkeypatch)
    headers = _owner(v1)
    for body, words in (({"capability": "docker", "mode": "sideways"}, "mode is one of"),
                        ({"capability": "docker", "mode": "block", "extra": 1}, "no field extra"),
                        ({"mode": "block"}, "needs capability"),
                        ({"capability": "docker", "mode": "block", "agents": "codex"}, "agents is a list")):
        refused = v1.client.post("/api/v1/permissions", headers=headers, json=body)
        assert refused.status_code == 400, body
        assert refused.json()["error"]["code"] == "invalid_request" and words in refused.json()["error"]["message"]
    assert written == []


def test_an_agent_sees_its_own_and_asks_from_its_own_process(v1, monkeypatch):
    shields = load_blackbox("shields")
    viewed, opened = [], []
    monkeypatch.setattr(shields, "permissions_view", lambda agent=None, project=None: viewed.append(agent) or {
        "permissions": [{"id": "docker", "mode": "ask"}]})
    monkeypatch.setattr(shields, "permission_requests", lambda: {"requests": [
        {"id": "r-1", "agent": "codex", "permission": "docker", "what": "build", "created": 5.0, "text": "Codex wants"},
        {"id": "r-2", "agent": "claude-code", "permission": "docker", "what": "x", "created": 6.0}]})
    monkeypatch.setattr(shields, "request_permission", lambda capability, agent, what, pid=0, folder="", instance="":
                        opened.append((capability, agent, what, pid)) or {
                            "id": "r-3", "agent": agent, "permission": capability, "what": what, "created": 7.0})
    as_agent(v1, "codex")
    assert v1.client.get("/api/v1/permissions", params={"agent": "claude-code"}).json()["items"] == [
        {"capability": "docker", "mode": "ask", "agent": "codex", "project": None}] and viewed == ["codex"]
    assert [row["id"] for row in v1.client.get("/api/v1/asks").json()["items"]] == ["r-1"]
    ask = v1.client.post("/api/v1/asks", json={"capability": "docker", "what": "build the image"}).json()
    assert (ask["id"], ask["agent"], ask["state"]) == ("r-3", "codex", "waiting")
    assert opened == [("docker", "codex", "build the image", 4242)]   # the pid of the connection
    assert v1.client.post("/api/v1/asks", json={"capability": "docker", "pid": 1}).status_code == 400
    monkeypatch.setattr(shields, "request_permission", lambda *a, **k: None)
    not_asked = v1.client.post("/api/v1/asks", json={"capability": "docker", "what": "x"})
    assert not_asked.status_code == 400 and "not asked for" in not_asked.json()["error"]["message"]


def test_deny_applies_at_once_and_once_is_held_like_any_loosening(v1, monkeypatch):
    written = _fake_writes(monkeypatch)
    requests = load_blackbox("shields.files.sandbox.permissions.requests")
    opened = requests.raise_request("docker", "codex", "inst-1", "/work", "build the image", pid=7)
    headers = _owner(v1)
    assert [row["id"] for row in v1.client.get("/api/v1/asks", headers=headers).json()["items"]] == [opened.id]
    once = v1.client.post(f"/api/v1/asks/{opened.id}/answer", headers=headers, json={"answer": "once"})
    assert once.status_code == 428 and "Let" in once.json()["approval"]["summary"] and written == []
    denied = v1.client.post(f"/api/v1/asks/{opened.id}/answer", headers=headers, json={"answer": "deny"})
    assert denied.status_code == 200 and denied.json()["state"] == "denied"
    assert written == [("answer", {"id": opened.id, "choice": "keep-blocked"})]
    assert v1.client.post("/api/v1/asks/r-none/answer", headers=headers, json={"answer": "deny"}).status_code == 404


def test_a_refused_held_change_reads_denied():
    approvals = load_blackbox("approvals")
    store = approvals.Approvals()
    store._key = b"k" * 32   # paired (tests may reach the store's internals)
    held = store.hold("/api/settings", b'{"mode":"audit"}', ["Switch to Audit"])
    assert store.answer(held.id, False, approvals.sign(store._key, approvals.answer_message("deny", held)))
    assert store.denied(held.id) and store.get(held.id) is None and not store.denied("other")
