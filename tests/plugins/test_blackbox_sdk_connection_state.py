"""What a client says about its engine across a lost connection and the engine's start window, in both clients.

The review of the connect changes: an owner client that connected normally read ``scope == "agent"`` once its
connection dropped (the drop cleared the key, and only the connect-while-down path remembered a key waits), and
``health()`` raised while the engine was starting instead of saying so. Blackbox's own commands then said "not
running" for an engine that was only starting.

Contracts, for the Python and the TypeScript client alike, against the test engine:
* an owner client stays ``scope == "owner"`` after its connection drops, as before it, so a caller never takes an
  owner for an agent because the engine restarted;
* ``health()`` while the engine is in its start window answers ``state == "starting"``, never raises;
* ``blackbox status`` and ``blackbox approve`` say an engine that is starting is starting, not that it is not running.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from _node_check import node

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

import blackbox
from blackbox import errors
from blackbox.testing import FakeEngine

TS_TESTING = (SDK / "typescript" / "dist" / "testing.js").as_uri()
TS_ERRORS = (SDK / "typescript" / "dist" / "errors.js").as_uri()
#: How many health reads the start window answers "starting": the connect, then the client's own health().
STARTING_READS = 3


def _node(script: str) -> dict:
    done = subprocess.run([node(), "--input-type=module", "-e", script], capture_output=True, text=True, timeout=90,
                          check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_python_owner_client_stays_the_owner_after_its_connection_drops():
    with FakeEngine() as engine:
        bb = blackbox.connect(home=engine.home, read_retries=0)
        assert bb.running and bb.scope == "owner"
        engine.stop()
        with pytest.raises(errors.EngineNotRunning):
            bb.findings.recent()
        assert bb.running is False and bb.scope == "owner"


def test_the_typescript_owner_client_stays_the_owner_after_its_connection_drops():
    seen = _node(f"""
      const {{ FakeEngine }} = await import({json.dumps(TS_TESTING)});
      const {{ EngineNotRunning }} = await import({json.dumps(TS_ERRORS)});
      const engine = await FakeEngine.start();
      const bb = await engine.connect({{ readRetries: 0 }});
      const before = bb.scope;
      await engine.stop();
      let lost = false;
      try {{ await bb.findings.recent(); }} catch (error) {{ lost = error instanceof EngineNotRunning; }}
      console.log(JSON.stringify({{ before, lost, running: bb.running, after: bb.scope }}));
      await engine.close();
    """)
    assert seen == {"before": "owner", "lost": True, "running": False, "after": "owner"}, seen


def test_the_python_clients_health_says_the_engine_is_starting():
    with FakeEngine() as engine:
        engine.fail_next("health.get", times=STARTING_READS, status=503, retry_after=1, code="engine_starting")
        bb = blackbox.connect(home=engine.home)
        assert bb.running is False
        assert bb.health().state == "starting"


def test_the_typescript_clients_health_says_the_engine_is_starting():
    seen = _node(f"""
      const {{ FakeEngine }} = await import({json.dumps(TS_TESTING)});
      const engine = await FakeEngine.start();
      try {{
        engine.failNext("health.get", {STARTING_READS}, 503, 1, "engine_starting");
        const bb = await engine.connect();
        console.log(JSON.stringify({{ running: bb.running, state: (await bb.health()).state }}));
      }} finally {{ await engine.close(); }}
    """)
    assert seen == {"running": False, "state": "starting"}, seen


class _Starting:
    """A client whose engine is in its start window, as the bundled SDK's connect() gives it."""

    running, scope = False, "owner"

    def health(self):
        return blackbox.Health(state="starting", api="v1")


def test_status_and_approve_say_a_starting_engine_is_starting(monkeypatch, capsys):
    from _blackbox_loader import load_blackbox
    cli = load_blackbox("cli")
    command = load_blackbox("approvals.approve_command")
    sdk = load_blackbox("kernel.bundled_sdk").client()
    monkeypatch.setattr(sdk, "connect", lambda **_: _Starting())
    assert cli._print_engine() is None
    shown = capsys.readouterr().out
    assert "starting" in shown and "not running" not in shown

    class _Tty:
        def __init__(self) -> None:
            self.text = ""

        def write(self, text: str) -> int:
            self.text += text
            return len(text)

        def flush(self) -> None:
            pass
    tty = _Tty()
    assert command._owner_client(tty) is None
    assert "starting" in tty.text and "not running" not in tty.text
