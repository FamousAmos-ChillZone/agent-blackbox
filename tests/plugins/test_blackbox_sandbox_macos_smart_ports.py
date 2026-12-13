"""Smart local ports on macOS (founder decision, safer defaults; LOOP-001 cycle 43;
``platform/macos/smart_ports.py``): an agent reaches the ports it opens itself and the ports the
person allowed, never a service that was already listening when it started.

The agent attack: a sandboxed agent talking to anything that listens on this Mac (a database with no
password, another app's local API, Blackbox's own node). Every test runs the REAL launcher with a
stand-in for the root helper's snapshot (the test's own file, trusted as root's through the owner
the launcher is given), 3 runs (LES-138).
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile, smart_ports

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
#: Inside the sandbox: connect to each port given; then open a server of its own and connect to it.
AGENT = """import socket, sys
for port in sys.argv[1:]:
    try:
        socket.create_connection(("127.0.0.1", int(port)), timeout=2).close(); print("open")
    except OSError as error:
        print("refused" if error.errno == 1 else f"error {error.errno}")
own = socket.socket(); own.bind(("127.0.0.1", 0)); own.listen(1)
try:
    socket.create_connection(("127.0.0.1", own.getsockname()[1]), timeout=2).close(); print("own-open")
except OSError as error:
    print("own-refused" if error.errno == 1 else f"own-error {error.errno}")
"""


def _listen() -> tuple[socket.socket, int]:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    threading.Thread(target=lambda: [server.accept()[0].close() for _ in range(16)], daemon=True).start()
    return server, server.getsockname()[1]


def _launch(tmp_path, allowances: Allowances, snapshot_ports, owner: int, *ports: int) -> subprocess.CompletedProcess:
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    profile = profiles / "codex.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances), encoding="utf-8")
    snapshot = tmp_path / "listening-ports"
    snapshot.write_text("".join(f"{port}\n" for port in snapshot_ports), encoding="utf-8")
    runner = launchers.runner(owner=owner, listening=str(snapshot))
    launch = ["/bin/sh", "-c", f'profile="$1"; shift; exec {runner} "$@"', "launcher", str(profile), sys.executable, "-c", AGENT,
              *map(str, ports)]
    return subprocess.run(launch, capture_output=True, text=True, timeout=60, check=False)


@REAL
@pytest.mark.parametrize("run", range(3))
def test_a_service_already_listening_is_refused_while_the_agents_own_and_allowed_ports_are_reached(tmp_path, run):
    existing, existing_port = _listen()
    allowed, allowed_port = _listen()
    try:
        outside = subprocess.run([sys.executable, "-c", AGENT, str(existing_port)], capture_output=True, text=True, timeout=30, check=True)
        assert outside.stdout.split()[0] == "open", "the service answers without the sandbox (the control)"
        done = _launch(tmp_path / f"r{run}", Allowances(ports=(allowed_port,)), (existing_port, allowed_port), os.getuid(),
                       existing_port, allowed_port)
        assert done.stdout.split() == ["refused", "open", "own-open"], (done.stdout, done.stderr)
    finally:
        existing.close()
        allowed.close()


@REAL
def test_without_a_trusted_snapshot_local_services_stay_reachable_and_it_is_said(tmp_path):
    existing, existing_port = _listen()
    try:
        done = _launch(tmp_path, Allowances(), (existing_port,), os.getuid() + 1, existing_port)   # not the trusted owner
        assert done.stdout.split()[0] == "open"
        assert f"blackbox: {smart_ports.UNAVAILABLE}" in done.stderr
    finally:
        existing.close()


def test_the_marker_rides_only_while_local_ports_is_not_refused():
    assert smart_ports.smart_lines(Allowances(ports=(3000,), dashboard_port=9700)) == ["; smart-local-ports 3000 9700"]
    assert smart_ports.smart_lines(Allowances(refused=frozenset({"local-ports"}))) == [], "refused: every local port is closed already"


def test_the_launcher_reads_the_file_the_helper_writes():
    """Drift: the Python path is the helper's LISTENING constant."""
    from pathlib import Path
    rust = Path(__file__).resolve().parents[2] / "plugins/blackbox/helper/src/platform/macos/egress_ports.rs"
    assert f'pub const LISTENING: &str = "{smart_ports.LISTENING}";' in rust.read_text(encoding="utf-8")


@REAL
def test_a_port_out_of_range_in_the_snapshot_never_stops_the_agent_starting(tmp_path):
    """Verifier's Low: a 0 or a port above 65535 made sandbox-exec refuse the profile (fail-open broken)."""
    existing, existing_port = _listen()
    try:
        done = _launch(tmp_path, Allowances(), ("0", "70000", "0080", "123456789012", existing_port), os.getuid(), existing_port)
        assert done.returncode == 0 and done.stdout.split()[0] == "refused", (done.stdout, done.stderr)
    finally:
        existing.close()
