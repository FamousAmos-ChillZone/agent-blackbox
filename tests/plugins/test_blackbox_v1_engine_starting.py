"""An engine that is still starting says so: ``engine_starting``, never ``engine_unavailable`` (engine SDK; the
companion app showed "engine down" for an engine that was only starting).

Contracts:
- while the saved settings are still being read, a v1 read of them answers 503 ``engine_starting`` with a
  ``Retry-After``, retryable — never a guessed mode, and never the code of a broken engine;
- while the server has not taken its port yet (the post-bind publish has not run), a health check that asks for a
  signed proof answers 503 ``engine_starting`` with a ``Retry-After`` — never a proof for no port, which a client
  reads as an engine that can not prove itself; a health check with no nonce still answers;
- a real failure (the engine could not judge a call) stays ``engine_unavailable``;
- the code is in the contract's list and its help page, and both clients raise ``EngineStarting``, an
  ``EngineUnavailable``, retryable, with the engine's wait.
Red on the branch before the code existed.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import BOUND_PORT, as_plain_program, build_v1

REPO = Path(__file__).resolve().parents[2]
TS_DIST = REPO / "plugins" / "blackbox" / "sdk" / "typescript" / "dist"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _starting(answer) -> dict:
    assert answer.status_code == 503, answer.text
    error = answer.json()["error"]
    assert error["code"] == "engine_starting" and error["retryable"] is True
    assert int(answer.headers["Retry-After"]) >= 1
    return error


def test_settings_still_being_read_answer_engine_starting(v1, monkeypatch):
    monkeypatch.setattr(load_blackbox("kernel.settings"), "read_settings", lambda: {"mode": "starting", "starting": True})
    _starting(v1.client.get("/api/v1/settings", headers=_owner(v1)))


def test_a_mode_that_can_not_be_read_once_started_is_not_starting(v1, monkeypatch):
    monkeypatch.setattr(load_blackbox("kernel.settings"), "read_settings", lambda: {"mode": "???", "starting": False})
    answer = v1.client.get("/api/v1/settings", headers=_owner(v1))
    assert answer.status_code == 503 and answer.json()["error"]["code"] == "engine_unavailable"


def test_a_proof_before_the_port_is_taken_answers_engine_starting(v1):
    _starting(v1.client.get("/api/v1/health", params={"nonce": "n" * 32}))
    assert v1.client.get("/api/v1/health").status_code == 200   # no proof asked: the engine answers
    v1.routes.publish(v1.app, BOUND_PORT)
    signed = v1.client.get("/api/v1/health", params={"nonce": "n" * 32})
    assert signed.status_code == 200 and signed.json()["proof"]


def test_a_real_failure_stays_engine_unavailable(v1, monkeypatch):
    def broken(*_args, **_kwargs):
        raise RuntimeError("the guard is broken")
    monkeypatch.setattr(load_blackbox("guard"), "tool_call_verdict", broken)
    answer = v1.client.post("/api/v1/check", headers=_owner(v1), json={"tool": "terminal", "args": {"command": "ls"}})
    assert answer.status_code == 503 and answer.json()["error"]["code"] == "engine_unavailable"


def test_the_code_is_in_the_contract_with_its_help_page(v1):
    errors = load_blackbox("engine.errors")
    assert "engine_starting" in errors.CODES and "engine_starting" in errors.RETRYABLE
    page = v1.client.get("/docs/errors/engine_starting")
    assert page.status_code == 200 and "starting" in page.text


_ANSWER = {"error": {"code": "engine_starting", "message": "the settings are still being read", "retryable": True,
                     "doc_url": "", "request_id": "r-1", "details": {}, "param": ""}}


def test_the_python_client_raises_engine_starting():
    from blackbox import errors
    error = errors.from_answer(503, _ANSWER, base_url="http://127.0.0.1:9700", retry_after=2.0)
    assert type(error) is errors.EngineStarting and isinstance(error, errors.EngineUnavailable)
    assert error.code == "engine_starting" and errors.retryable(error) and error.retry_after == 2.0


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_raises_engine_starting():
    script = f"""
      const errors = await import({json.dumps((TS_DIST / 'errors.js').as_uri())});
      const error = errors.fromAnswer(503, {json.dumps(_ANSWER)}, "http://127.0.0.1:9700", "", 2);
      console.log(JSON.stringify({{ starting: error instanceof errors.EngineStarting,
        unavailable: error instanceof errors.EngineUnavailable, code: error.code, retryable: error.retryable,
        wait: error.retryAfter }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=60, check=True).stdout)
    assert shown == {"starting": True, "unavailable": True, "code": "engine_starting", "retryable": True, "wait": 2}
