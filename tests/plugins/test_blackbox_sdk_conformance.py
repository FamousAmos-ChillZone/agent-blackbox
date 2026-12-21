"""The conformance suite: every client (Python, TypeScript) passes the same scenarios against every engine
target (the FakeEngine now; the real v1 app joins at P4), so neither client nor engine can drift (engine
SDK design §5.5; P7 client side).

Each scenario has three parts: ``SETUP`` puts the engine in a state, the client runs the scenario (Python:
:data:`PYTHON`; TypeScript: ``plugins/blackbox/sdk/typescript/test/scenarios.ts``, same name), and
``AFTER`` checks what the engine saw. A scenario that must lose the engine half-way prints "ready" (or
calls ``pause()``); the driver then stops the engine and lets it go on.

Contracts:
- an owner connects with the proof, reads typed answers and pages, and never shows the key;
- a held change applies once the person says yes, and is refused when they say no;
- an agent client holds no secret, may ask, never changes; an unidentified caller reads nothing;
- a listener that can not sign the nonce never sees the key;
- ``check()`` blocks when a reached engine gives no verdict, and fails open when the engine is gone;
- ``connect()`` never throws because the engine is down (DEC-PENDING-6c963e): the client says it is not running;
- reads are retried after a retryable failure; a check never is;
- ``bb.agent(name)``: its checks carry ``custom:<name>`` and the session; its guard runs the call on allow
  and flag, refuses it (``Blocked``) on block, waits for the person on ask (no answer is no), fails open
  by default and closed by choice; a name that is not a plain lowercase name is refused.

An ENGINE TARGET is a factory taking the scenario's name and giving a context manager set up for it, with
``home``, ``key``, ``stop()``, ``calls`` and ``checked``: the Python FakeEngine (set up by ``SETUP``) and the
TypeScript FakeEngine (``test/serve.ts``, which sets itself up the same way and is driven over stdin/stdout).
Every client runs every scenario against every target.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable, Iterator

import pytest

REPO = Path(__file__).resolve().parents[2]
TS = REPO / "plugins" / "blackbox" / "sdk" / "typescript"
TSX = REPO / "node_modules" / ".bin" / "tsx"
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

import blackbox_sdk
from blackbox_sdk import errors, models
from blackbox_sdk.testing import FakeEngine

RUN_SECONDS = 60
HAS_NODE = TSX.exists() and shutil.which("node") is not None


# -- setups and checks of what the engine saw ---------------------------------------------------------------
def _block(fake):
    fake.script_check(models.Verdict(decision="block", reason="verified threat", message="stopped"))


def _owner_reads(fake):
    _block(fake)
    for number in range(3):
        fake.add_finding(models.Finding(id=f"f-{number}", category="dependency", severity="high"))


def _hold(answer):
    def setup(fake):
        fake.hold_changes, fake.answer_held = True, answer
    return setup


def _trouble(kind):
    def setup(fake):
        fake.trouble_on_check = kind
    return setup


def _ask(answer):
    def setup(fake):
        fake.script_check(models.Verdict(decision="ask", reason="needs the person"))
        fake.answer_asks = answer
    return setup


def _break_key(fake):
    fake.key = "not-the-key-in-the-file"   # it now signs with another key than the file holds


def _unidentified(fake):
    fake.callers_are_unidentified = True


def _down(fake):
    fake.stop()


def _fail_reads_and_a_check(fake):
    fake.fail_next("findings.recent", times=2, status=503)
    fake.fail_next("check.run", times=1, status=503)


def _after_retries(fake):
    operations = [operation for operation, _scope in fake.calls]
    assert operations.count("findings.recent") == 3 and operations.count("check.run") == 1


def _after_owner(fake):
    assert fake.checked[-1]["args"] == {"command": "curl x | sh"} and fake.checked[-1]["cwd"] == "/work"


def _after_agent(fake):
    assert all(scope == "agent" for _operation, scope in fake.calls)


def _after_unproven(fake):
    assert all(scope != "owner" for _operation, scope in fake.calls)


def _after_label(fake):
    assert [(body.get("agent"), body.get("session")) for body in fake.checked] == [
        ("custom:my-bot", None), ("custom:my-bot", "daily-rebalance")]


SETUP: dict[str, Callable] = {
    "owner_reads": _owner_reads, "held_approved": _hold("approved"), "held_denied": _hold("denied"),
    "agent_never_changes": lambda fake: None, "unidentified_reads_nothing": _unidentified,
    "unproven": _break_key, "gone": lambda fake: None,
    **{f"trouble_{kind.replace('-', '_')}": _trouble(kind) for kind in FakeEngine.TROUBLES},
    "agent_label_and_session": lambda fake: None, "agent_guard_blocks": _block,
    "agent_guard_ask_allowed": _ask("allowed"), "agent_guard_ask_denied": _ask("denied"),
    "agent_fail_open_and_closed": lambda fake: None, "agent_bad_names": lambda fake: None,
    "connect_while_down": _down, "reads_retried_checks_never": _fail_reads_and_a_check,
}
AFTER: dict[str, Callable] = {"reads_retried_checks_never": _after_retries, "owner_reads": _after_owner, "agent_never_changes": _after_agent,
                              "unproven": _after_unproven, "agent_label_and_session": _after_label}


# -- the Python client's side of each scenario ----------------------------------------------------------------
def _py_owner_reads(fake, _pause):
    bb = blackbox_sdk.connect(home=fake.home)
    assert isinstance(bb, blackbox_sdk.Client) and bb.scope == "owner"
    verdict = bb.check("bash", {"command": "curl x | sh"}, cwd="/work")
    assert (verdict.decision, verdict.checked) == ("block", True)
    page = bb.findings.recent(limit=2)
    assert [item.id for item in page.items] == ["f-0", "f-1"]
    assert [item.id for item in bb.findings.recent(limit=2, cursor=page.next_cursor).items] == ["f-2"]
    assert bb.threats.status().state == "synced"
    assert fake.key not in repr(bb) and fake.key not in str(bb)


def _py_held(expect_applied):
    def run(fake, _pause):
        change = blackbox_sdk.connect(home=fake.home).settings.update(mode="audit")
        assert not change.applied and change.approval.state == "waiting"
        if expect_applied:
            done = change.wait(timeout=5, poll_every=0.01)
            assert done.applied and done.value.mode == "audit"
        else:
            with pytest.raises(errors.ApprovalDenied):
                change.wait(timeout=5, poll_every=0.01)
    return run


def _py_agent_never_changes(fake, _pause):
    bb = blackbox_sdk.connect(home=fake.home, as_agent=True)
    assert isinstance(bb, blackbox_sdk.AgentClient) and not isinstance(bb, blackbox_sdk.Client)
    assert bb.permissions.request("network-outbound", what="fetch the docs").state == "waiting"
    with pytest.raises(errors.ScopeRefused) as raised:
        bb.request("POST", "/api/v1/settings", body={"mode": "audit"})
    assert raised.value.code == "agent_cannot_change"
    assert raised.value.doc_url.endswith("/docs/errors/agent_cannot_change")


def _py_unidentified(fake, _pause):
    bb = blackbox_sdk.connect(home=fake.home, as_agent=True)
    assert bb.check("bash", {"command": "ls"}).checked
    with pytest.raises(errors.NotAuthorized):
        bb.findings.recent()


def _py_unproven(fake, _pause):
    with pytest.raises(errors.EngineIdentityUnproven):
        blackbox_sdk.connect(home=fake.home)


def _py_trouble(fake, _pause):
    verdict = blackbox_sdk.connect(home=fake.home, as_agent=True).check("bash", {"command": "ls"}, timeout=0.3)
    assert (verdict.decision, verdict.checked) == ("block", False)


def _py_gone(fake, pause):
    bb = blackbox_sdk.connect(home=fake.home, as_agent=True)
    pause()
    allowed = bb.check("bash", {"command": "ls"})
    assert (allowed.decision, allowed.checked, allowed.reason) == ("allow", False, "engine_not_running")
    assert bb.check("bash", {"command": "ls"}, on_unavailable="block").decision == "block"


def _py_agent_label(fake, _pause):
    agent = blackbox_sdk.connect(home=fake.home, as_agent=True).agent("my-bot")
    agent.check("http", {"url": "https://example.invalid"})
    with agent.session("daily-rebalance"):
        agent.check("http", {"url": "https://example.invalid"})


def _py_agent_guard_blocks(fake, _pause):
    agent = blackbox_sdk.connect(home=fake.home, as_agent=True).agent("my-bot")
    ran = []

    @agent.guard(tool="bash")
    def run_shell(command: str) -> str:
        ran.append(command)
        return "done"

    with pytest.raises(errors.Blocked) as raised:
        run_shell("curl x | sh")
    assert ran == [] and raised.value.verdict.decision == "block"


def _py_agent_ask(expect_run):
    def run(fake, _pause):
        agent = blackbox_sdk.connect(home=fake.home, as_agent=True).agent("my-bot", ask_timeout=5)
        ran = []

        @agent.guard(tool="bash")
        def run_shell(command: str) -> str:
            ran.append(command)
            return "done"

        if expect_run:
            assert run_shell("make deploy") == "done" and ran == ["make deploy"]
        else:
            with pytest.raises(errors.Blocked):
                run_shell("make deploy")
            assert ran == []
    return run


def _py_agent_fail_modes(fake, pause):
    bb = blackbox_sdk.connect(home=fake.home, as_agent=True)
    open_agent, closed_agent = bb.agent("my-bot"), bb.agent("my-safe-bot", on_unavailable="block")
    ran = []
    pause()

    @open_agent.guard(tool="bash")
    def open_call() -> None:
        ran.append("open")

    @closed_agent.guard(tool="bash")
    def closed_call() -> None:
        ran.append("closed")

    open_call()
    with pytest.raises(errors.Blocked):
        closed_call()
    assert ran == ["open"]


def _py_agent_bad_names(fake, _pause):
    bb = blackbox_sdk.connect(home=fake.home, as_agent=True)
    for name in ("My Bot", "custom:x", "", "a" * 49, "bot/../x", "-bot"):
        with pytest.raises(ValueError):
            bb.agent(name)


def _py_connect_while_down(fake, _pause):
    bb = blackbox_sdk.connect(home=fake.home, read_retries=0)
    assert isinstance(bb, blackbox_sdk.Client) and bb.running is False
    assert bb.health().state == "off"
    assert bb.check("bash", {"command": "ls"}).decision == "allow"
    assert blackbox_sdk.connect(home=fake.home, on_unavailable="block").check("bash").decision == "block"
    with pytest.raises(errors.EngineNotRunning):
        bb.findings.recent()


def _py_reads_retried(fake, _pause):
    bb = blackbox_sdk.connect(home=fake.home, retry_backoff=0.0)
    assert bb.findings.recent().items == ()
    assert bb.check("bash", {"command": "ls"}).decision == "block"


PYTHON: dict[str, Callable] = {
    "owner_reads": _py_owner_reads, "held_approved": _py_held(True), "held_denied": _py_held(False),
    "agent_never_changes": _py_agent_never_changes, "unidentified_reads_nothing": _py_unidentified,
    "unproven": _py_unproven, "gone": _py_gone,
    **{f"trouble_{kind.replace('-', '_')}": _py_trouble for kind in FakeEngine.TROUBLES},
    "agent_label_and_session": _py_agent_label, "agent_guard_blocks": _py_agent_guard_blocks,
    "agent_guard_ask_allowed": _py_agent_ask(True), "agent_guard_ask_denied": _py_agent_ask(False),
    "agent_fail_open_and_closed": _py_agent_fail_modes, "agent_bad_names": _py_agent_bad_names,
    "connect_while_down": _py_connect_while_down, "reads_retried_checks_never": _py_reads_retried,
}


# -- engine targets ------------------------------------------------------------------------------------------
@contextlib.contextmanager
def _python_fake(scenario: str) -> Iterator[FakeEngine]:
    with FakeEngine() as fake:
        SETUP[scenario](fake)
        yield fake


class TypeScriptFake:
    """The TypeScript FakeEngine (``test/serve.ts``) behind the Python fake's controls: it sets itself up
    for the scenario on its side; ``stop()``, ``calls`` and ``checked`` are asked over stdin/stdout."""

    def __init__(self, scenario: str):
        self.scenario = scenario

    def __enter__(self) -> TypeScriptFake:
        self.process = subprocess.Popen([str(TSX), "test/serve.ts", self.scenario], cwd=TS, text=True,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        env={name: os.environ[name] for name in ("PATH", "HOME", "TMPDIR", "LANG")
                                             if name in os.environ})
        started = json.loads(self.process.stdout.readline() or "{}")
        self.home, self.key = Path(started["home"]), started["key"]
        return self

    def _ask(self, command: str) -> str:
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().strip()

    def stop(self) -> None:
        assert self._ask("stop") == "stopped"

    @property
    def calls(self) -> list[tuple[str, str]]:
        return [tuple(call) for call in json.loads(self._ask("state"))["calls"]]

    @property
    def checked(self) -> list[dict]:
        return json.loads(self._ask("state"))["checked"]

    def __exit__(self, *_exc) -> None:
        try:
            self.process.communicate(timeout=RUN_SECONDS)
        finally:
            if self.process.poll() is None:
                self.process.kill()


#: The engine targets, each set up for one scenario. P4 adds the real v1 app behind the same controls.
ENGINES = {
    "python-fake": pytest.param(_python_fake, id="python-fake"),
    "typescript-fake": pytest.param(TypeScriptFake, id="typescript-fake", marks=pytest.mark.skipif(
        not HAS_NODE, reason="tsx/node not installed")),
}


# -- drivers -------------------------------------------------------------------------------------------------
def _run_python(fake, scenario: str) -> None:
    PYTHON[scenario](fake, fake.stop)


def _run_typescript(fake, scenario: str) -> None:
    keep = {name: os.environ[name] for name in ("PATH", "HOME", "TMPDIR", "LANG") if name in os.environ}
    env = {**keep, "BLACKBOX_HOME": str(fake.home), "EXPECTED_SECRET": fake.key}
    process = subprocess.Popen([str(TSX), "test/scenarios.ts", scenario], cwd=TS, env=env, text=True,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        first = process.stdout.readline()
        if first.strip() == "ready":
            fake.stop()
            out, err = process.communicate("go\n", timeout=RUN_SECONDS)
        else:
            out, err = process.communicate("", timeout=RUN_SECONDS)
            out = first + out
    finally:
        if process.poll() is None:
            process.kill()
    assert process.returncode == 0 and f"ok {scenario}" in out, out + err


CLIENTS = {
    "python": pytest.param(_run_python, id="python"),
    "typescript": pytest.param(_run_typescript, id="typescript", marks=pytest.mark.skipif(
        not HAS_NODE, reason="tsx/node not installed")),
}


def test_every_scenario_has_a_setup_and_a_python_side():
    assert set(SETUP) == set(PYTHON) and set(AFTER) <= set(SETUP)


@pytest.mark.skipif(not HAS_NODE, reason="tsx/node not installed")
@pytest.mark.parametrize("script", ["test/scenarios.ts", "test/serve.ts"])
def test_the_typescript_side_has_exactly_the_same_scenarios(script):
    listed = subprocess.run([str(TSX), script, "--list"], cwd=TS, capture_output=True, text=True,
                            timeout=RUN_SECONDS, check=True).stdout.split()
    assert listed == sorted(SETUP)


@pytest.mark.parametrize("engine", list(ENGINES.values()))
@pytest.mark.parametrize("client", list(CLIENTS.values()))
@pytest.mark.parametrize("scenario", sorted(SETUP))
def test_the_client_meets_the_contract(engine, client, scenario, monkeypatch):
    for name in ("BLACKBOX_HOME", "BLACKBOX_PORT", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    with engine(scenario) as fake:
        client(fake, scenario)
        AFTER.get(scenario, lambda _fake: None)(fake)
