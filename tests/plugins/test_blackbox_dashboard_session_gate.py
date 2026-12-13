"""The dashboard's change token goes only to a browser the person paired, and to Blackbox's own programs.

Open security record 2026-12-03-dev-node-dashboard-get-surface-readable- (scorecard M-A7 / X1): ``GET
/api/session`` gave the change token to any local program sending ``Host: 127.0.0.1``, and the dashboard
port is open to sandboxed agents (DEC-193): any agent could take it and switch Blackbox off. Contract:
no caller without a paired browser's cookie gets the token, whatever headers it sends; pairing needs the
person's password (the system prompt, or ``blackbox approve``) and gives an HttpOnly, SameSite=Strict
cookie; Blackbox's own programs read the token from a key file; a hook event and a helper report pass
without it (their handlers prove the sender).
"""

from __future__ import annotations

import os
import stat

import pytest

pytestmark = pytest.mark.browser_pairing


def _prompt(answer):
    """No real password dialog ever (LES-120): the prompt on the copy the app loaded answers *answer*."""
    def fake(reasons, *args, **kwargs):
        return answer
    return fake


@pytest.fixture
def client(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from _blackbox_loader import load_blackbox

    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    prompt = load_blackbox("approvals.system_prompt")
    monkeypatch.setattr(prompt, "ask", _prompt(prompt.NOT_SHOWN))   # a test that forgets still shows nothing
    server = load_blackbox("dashboard.server")
    # Not ``with TestClient``: that runs the start-up loops (a graph sync, the runtime) on this machine.
    return TestClient(server.create_app(), base_url="http://127.0.0.1:9700")


SPOOFED = {"Origin": "http://127.0.0.1:9700", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors"}


@pytest.mark.parametrize("headers", [{}, SPOOFED], ids=["curl", "a program sending a browser's headers"])
def test_a_local_program_gets_no_change_token(client, headers):
    answer = client.get("/api/session", headers=headers)
    assert answer.status_code == 200 and answer.json() == {"token": "", "pair": "needed"}


def test_a_change_without_the_token_is_refused(client):
    assert client.post("/api/settings", json={"mode": "audit"}).status_code == 403


def _pair(client, monkeypatch, outcome: str):
    from _blackbox_loader import load_blackbox
    monkeypatch.setattr(load_blackbox("approvals.system_prompt"), "ask", _prompt(outcome))
    held = client.post("/api/browser-pair").json()
    return held, client.post("/api/browser-pair/confirm", json={"id": held["id"]})


def test_a_browser_the_person_confirms_gets_a_strict_cookie_and_then_the_token(client, monkeypatch):
    from _blackbox_loader import load_blackbox
    session_token = load_blackbox("kernel.session_token")
    _held, answer = _pair(client, monkeypatch, load_blackbox("approvals.system_prompt").CONFIRMED)
    cookie = answer.headers.get("set-cookie", "")
    assert answer.status_code == 200 and "HttpOnly" in cookie and "samesite=strict" in cookie.lower()
    assert client.get("/api/session").json()["token"] == session_token.read() != ""


def test_a_refused_password_pairs_nothing(client, monkeypatch):
    from _blackbox_loader import load_blackbox
    _held, answer = _pair(client, monkeypatch, load_blackbox("approvals.system_prompt").REFUSED)
    assert answer.status_code == 403 and "set-cookie" not in answer.headers
    assert client.get("/api/session").json()["token"] == ""


def test_a_pairing_confirmed_in_a_terminal_is_claimed_once(client):
    from _blackbox_loader import load_blackbox
    approvals = load_blackbox("approvals")
    held = client.post("/api/browser-pair").json()
    assert client.post("/api/browser-pair/claim", json={"id": held["id"]}).status_code == 403   # not confirmed yet
    approvals.STORE.approve_confirmed(held["id"])                                               # blackbox approve (sudo)
    assert client.post("/api/browser-pair/claim", json={"id": held["id"]}).status_code == 200
    assert client.post("/api/browser-pair/claim", json={"id": held["id"]}).status_code == 403   # once


def test_blackboxs_own_programs_read_the_token_from_an_owner_only_key_file(client):
    from _blackbox_loader import load_blackbox
    session_token = load_blackbox("kernel.session_token")
    assert session_token.path().name.endswith(".key")              # both layers refuse *.key to agents
    assert stat.S_IMODE(os.stat(session_token.path()).st_mode) == 0o600 and session_token.read()


@pytest.mark.parametrize("path", ["/api/agent-hooks/event", "/api/shields/network-shield/api/enforcer-report"])
def test_a_hook_event_and_a_helper_report_pass_the_boundary_without_the_token(client, path):
    """Their handlers prove the sender (DEC-144; the helper's signature): never the boundary's 403."""
    answer = client.post(path, json={})
    assert not (answer.status_code == 403 and "session token" in str(answer.json().get("error", "")))


def test_an_agent_reading_the_token_file_is_refused(tmp_path, monkeypatch):
    """The key file sits where both layers refuse an agent (the hooks here)."""
    from plugins.blackbox import guard, ruleset
    from plugins.blackbox.guard import background, hooks
    from plugins.blackbox.kernel import config, session_token
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    session_token.write("x" * 43)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="audit", report=False))
    assert guard.tool_call_verdict("terminal", {"command": f"cat {session_token.path()}"})["decision"] == "block"


def test_no_test_can_show_the_person_a_real_password_dialog():
    """LES-120 on every module copy: the real prompter run inside a test never reaches the person."""
    from _blackbox_loader import load_blackbox
    for prompt in (load_blackbox("approvals.system_prompt"), __import__("plugins.blackbox.approvals.system_prompt", fromlist=["x"])):
        for system in ("Darwin", "Linux"):
            with pytest.raises(OSError, match="LES-120"):
                prompt.PROMPTERS[system]("test")   # ask() reads the OSError as "refused"
