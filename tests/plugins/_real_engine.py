"""The REAL v1 app as its own process, for tests that must meet the engine itself, not a fake or an app in pytest's
own process (which would share its interpreter lock).

Usage::

    from _real_engine import real_engine

    def test_x(tmp_path):
        with real_engine(tmp_path) as home:          # the engine's Blackbox home: engine.json and the owner key
            bb = blackbox.connect(home=home)

The engine runs ``server.create_app()`` under uvicorn on a free loopback port, with a temp ``HOME``, ``HERMES_HOME`` and
``BLACKBOX_HOME``, none of the dashboard's start-up loops (``lifespan="off"``), and its port published as the real
post-bind step does (``v1_routes.publish``: engine.json and the key file). Every caller is judged as one plain program
(``/usr/bin/bench``). WHY a test using it is marked ``integration`` and runs on the test VM only (LES-120): it starts
Blackbox's own app, which never runs on a person's own machine.
"""

from __future__ import annotations

import contextlib
import os
import select
import subprocess
import sys
from pathlib import Path
from typing import Iterator

REPO = Path(__file__).resolve().parents[2]
START_SECONDS = 60
ENGINE = r"""
import os, socket, sys, threading
sys.path.insert(0, sys.argv[1])
import uvicorn
from plugins.blackbox.dashboard import server, v1_routes
from plugins.blackbox import agent_hooks
v1_routes.scope.asker_of = lambda _request: agent_hooks.Asker(pid=1, program="/usr/bin/bench", signer="", agent="",
                                                              read=True)
app = server.create_app()
with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
engine = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, lifespan="off", log_level="error"))
thread = threading.Thread(target=engine.run, daemon=True)
thread.start()
waiting = threading.Event()
while not engine.started:
    waiting.wait(0.01)
v1_routes.publish(app, port)
print("ready", flush=True)
sys.stdin.readline()
engine.should_exit = True
thread.join(10)
"""


@contextlib.contextmanager
def real_engine(tmp_path: Path) -> Iterator[Path]:
    """The engine running on a temp home under *tmp_path*; yields its Blackbox home and stops it after."""
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "HERMES_HOME": str(tmp_path / "hermes"),
           "BLACKBOX_HOME": str(tmp_path / "blackbox"), "TZ": "UTC"}
    (tmp_path / "blackbox").mkdir()
    process = subprocess.Popen([sys.executable, "-c", ENGINE, str(REPO)], env=env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, text=True)
    try:
        ready, _, _ = select.select([process.stdout], [], [], START_SECONDS)   # never wait on an engine that hangs
        assert ready and process.stdout.readline().strip() == "ready", "the engine did not start in time"
        yield tmp_path / "blackbox"
    finally:
        process.communicate("stop\n", timeout=START_SECONDS)


__all__ = ["real_engine"]
