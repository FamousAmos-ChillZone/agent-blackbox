"""One connection rule for every local caller of the dashboard (BB-PENDING-d11842; the engine SDK's connection rule).

Two kinds of caller, and nothing in between:

* **the person and Blackbox's own programs** may change protection. They carry the change token: a browser the
  person paired (its cookie, then ``GET /api/session``), or a Blackbox program outside the sandbox that reads it from
  the owner-only key file (``kernel.session_token``) both layers refuse to agents;
* **an agent, or the runtime it runs in** (a hook event, OpenClaw's verdict ask, the sandbox's go-between client),
  asks only about ITSELF and carries no token: any file it could read, the agent could read too. Each such endpoint
  names its caller from the connection's own process and decides for that agent; none can approve, answer or loosen
  anything (an answer waits at the approval gate for the companion app's signature or the person's password).

The bug this closes: OpenClaw's verdict ask took the token from ``/api/session``, which since the browser boundary
gives it to paired browsers only, so every verdict call was refused and OpenClaw fell back to its own older checks.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.browser_pairing

REPO = Path(__file__).resolve().parents[2]
TOKEN_ERROR = "missing or invalid session token"
AGENT_ASKS = ["/api/guard/verdict", "/api/guard/after"]
#: Changes only the person may make: each still needs the token.
PERSONS_CHANGES = ["/api/settings", "/api/shields/file-shield/api/permission-set",
                   "/api/shields/file-shield/api/permission-answer"]


@pytest.fixture
def bare_client(tmp_path, monkeypatch):
    """The real app, asked by THIS test process: a local program, not a browser."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from _blackbox_loader import load_blackbox

    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    prompt = load_blackbox("approvals.system_prompt")
    monkeypatch.setattr(prompt, "ask", lambda *args, **kwargs: prompt.NOT_SHOWN)
    server = load_blackbox("dashboard.server")
    return TestClient(server.create_app(), base_url="http://127.0.0.1:9700")   # never `with`: no start-up loops


@pytest.mark.parametrize("route", AGENT_ASKS)
def test_an_agents_verdict_ask_reaches_its_handler_without_the_token(bare_client, route):
    answer = bare_client.post(route, json={"tool_name": "exec", "args": {"command": "ls"}})
    assert answer.json().get("error") != TOKEN_ERROR, answer.text[:300]


@pytest.mark.parametrize("route", AGENT_ASKS)
def test_a_web_page_still_can_not_ask_for_a_verdict(bare_client, route):
    answer = bare_client.post(route, json={"tool_name": "exec", "args": {}}, headers={"Origin": "https://attacker.example"})
    assert answer.status_code == 403 and answer.json().get("error") == "forbidden origin"


@pytest.mark.parametrize("route", PERSONS_CHANGES)
def test_what_only_the_person_may_change_still_needs_the_token(bare_client, route):
    answer = bare_client.post(route, json={})
    assert answer.status_code == 403 and answer.json().get("error") == TOKEN_ERROR


def test_every_go_between_endpoint_is_reachable_without_the_token():
    """Drift guard (LES-137): every endpoint the sandbox's go-between client calls is one the boundary lets through."""
    from _blackbox_loader import load_blackbox
    gate = load_blackbox("dashboard.session_gate")
    sandbox = load_blackbox("shields.files.sandbox")
    names = {*sandbox.brokered.API_WRITES, *sandbox.packages.API_WRITES}
    assert names and all(f"/api/shields/file-shield/api/{name}" in gate.OPEN_CHANGES for name in names), \
        sorted(name for name in names if f"/api/shields/file-shield/api/{name}" not in gate.OPEN_CHANGES)


# -- the OpenClaw plugin's client ----------------------------------------------------------------------------------
#: The repository's own tsx (a worktree links the main checkout's node_modules, LES-289), else one on the PATH.
TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")
HARNESS = """
import { VerdictClient } from "%s";
const calls = [];
const verdict = { findings: [], blocked: [], decision: "allow", message: "" };
const fake = async (url, init) => {
  calls.push({ url, headers: (init && init.headers) || {} });
  if (url.endsWith("/api/session")) return new Response(JSON.stringify({ token: "", pair: "needed" }), { status: 200 });
  return new Response(JSON.stringify(verdict), { status: 200, headers: { "content-type": "application/json" } });
};
const client = new VerdictClient("http://127.0.0.1:9700", fake, 2000);
const got = await client.ask("exec", { command: "ls" });
process.stdout.write(JSON.stringify({ got, calls }));
"""


@pytest.mark.skipif(TSX is None, reason="tsx runs the plugin's TypeScript (npm install in the main checkout)")
def test_openclaw_asks_for_its_verdict_without_reading_the_session_or_sending_a_token(tmp_path):
    script = tmp_path / "harness.mts"
    script.write_text(HARNESS % (REPO / "integrations/openclaw/src/verdictClient.ts").as_uri(), encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    result = json.loads(done.stdout)
    assert result["got"] and result["got"]["decision"] == "allow", result
    assert [call["url"] for call in result["calls"]] == ["http://127.0.0.1:9700/api/guard/verdict"]
    assert not any(key.lower() == "x-blackbox-token" for call in result["calls"] for key in call["headers"])


def test_the_sandboxs_go_between_client_never_reads_the_session(monkeypatch):
    """The client runs INSIDE the agent's sandbox: it holds no token and asks for none (one connection rule)."""
    from plugins.blackbox.shields.files.sandbox.packages import client
    read: list[str] = []
    monkeypatch.setattr(client, "_read", lambda url, path, token="": (read.append(path), (200, {"lines": [], "done": True, "exit": 0}))[1])
    monkeypatch.setattr(client, "_ask", lambda url, path, token, body: (200, {"job": "j1"}))
    assert client.main(["brew-client.py", "http://127.0.0.1:9", "--action", "open-link", "https://example.org"]) == 0
    assert "/api/session" not in read and read, read
