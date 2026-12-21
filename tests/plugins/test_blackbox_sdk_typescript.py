"""The TypeScript client keeps the same contract as the Python one: each scenario in
``plugins/blackbox/sdk/typescript/test/scenarios.ts`` runs against the Python FakeEngine (engine SDK P6).

Contracts:
- the committed ``src/models.ts`` is exactly what the engine's records and route table generate;
- the TypeScript sources type-check (``tsc --noEmit``);
- an owner connects with the proof, gets typed answers and pages, and never shows the key;
- a held change waits and applies when the person says yes, and throws ``ApprovalDenied`` when they say no;
- an agent client holds no secret, has only the self-scoped namespaces, may ask, and may never change;
- a listener that can not sign the nonce never sees the key;
- ``check()`` is a block when a reached engine gives no verdict, and lets the call through (fail-open) when
  the engine is gone unless asked to block.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.engine import contract

REPO = Path(__file__).resolve().parents[2]
TS = REPO / "plugins" / "blackbox" / "sdk" / "typescript"
TSX, TSC = REPO / "node_modules" / ".bin" / "tsx", REPO / "node_modules" / ".bin" / "tsc"
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

from blackbox_sdk import models
from blackbox_sdk.testing import FakeEngine

needs_node = pytest.mark.skipif(not TSX.exists() or shutil.which("node") is None, reason="tsx/node not installed")
#: A scenario's run limit, well inside the runner's per-file limit (LES-268).
RUN_SECONDS = 60


def _env(fake: FakeEngine) -> dict:
    keep = {name: os.environ[name] for name in ("PATH", "HOME", "TMPDIR", "LANG") if name in os.environ}
    return {**keep, "BLACKBOX_HOME": str(fake.home), "EXPECTED_SECRET": fake.key}


def _run(fake: FakeEngine, scenario: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(TSX), "test/scenarios.ts", scenario], cwd=TS, env=_env(fake), capture_output=True,
                          text=True, timeout=RUN_SECONDS, check=False)


def _passed(result: subprocess.CompletedProcess, scenario: str) -> None:
    assert result.returncode == 0 and f"ok {scenario}" in result.stdout, result.stdout + result.stderr


def test_the_committed_typescript_models_are_what_the_source_generates():
    committed = (TS / "src" / "models.ts").read_text(encoding="utf-8")
    assert committed == contract.typescript_models_text(), "run: python -m plugins.blackbox.engine.contract"


@pytest.mark.skipif(not TSC.exists(), reason="typescript not installed")
def test_the_typescript_sources_type_check():
    result = subprocess.run([str(TSC), "--noEmit", "-p", str(TS)], capture_output=True, text=True,
                            timeout=RUN_SECONDS, check=False)
    assert result.returncode == 0, result.stdout + result.stderr


@needs_node
def test_an_owner_connects_and_reads_typed_answers():
    with FakeEngine() as fake:
        fake.script_check(models.Verdict(decision="block", reason="verified threat", message="stopped"))
        for number in range(3):
            fake.add_finding(models.Finding(id=f"f-{number}", category="dependency", severity="high"))
        _passed(_run(fake, "owner"), "owner")
        assert fake.checked[-1] == {"tool": "exec", "args": {"command": "curl x | sh"}, "cwd": "/work"}


@needs_node
@pytest.mark.parametrize(("answer", "scenario"), [("approved", "held"), ("denied", "denied")])
def test_a_held_change_waits_for_the_person(answer, scenario):
    with FakeEngine() as fake:
        fake.hold_changes, fake.answer_held = True, answer
        _passed(_run(fake, scenario), scenario)


@needs_node
def test_an_agent_client_asks_but_never_changes():
    with FakeEngine() as fake:
        _passed(_run(fake, "agent"), "agent")
        assert all(scope == "agent" for _operation, scope in fake.calls)


@needs_node
def test_a_listener_that_can_not_sign_never_sees_the_key():
    with FakeEngine() as fake:
        fake.key = "not-the-key-in-the-file"   # the fake now signs with another key than the file holds
        _passed(_run(fake, "unproven"), "unproven")
        assert all(scope != "owner" for _operation, scope in fake.calls)


@needs_node
@pytest.mark.parametrize("trouble", FakeEngine.TROUBLES)
def test_a_reached_engine_without_a_verdict_is_a_block(trouble):
    with FakeEngine() as fake:
        fake.trouble_on_check = trouble
        _passed(_run(fake, "trouble"), "trouble")


@needs_node
def test_an_engine_that_is_gone_lets_the_call_through_unless_asked_to_block():
    with FakeEngine() as fake:
        process = subprocess.Popen([str(TSX), "test/scenarios.ts", "gone"], cwd=TS, env=_env(fake), text=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            assert process.stdout.readline().strip() == "ready"
            fake.stop()
            out, err = process.communicate("go\n", timeout=RUN_SECONDS)
        finally:
            if process.poll() is None:
                process.kill()
        assert process.returncode == 0 and "ok gone" in out, out + err
