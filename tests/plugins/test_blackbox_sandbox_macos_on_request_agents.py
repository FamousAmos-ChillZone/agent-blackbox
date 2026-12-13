"""Per-user launch agents that start work on request are refused to sandboxed agents (DOM-007 N2.12;
``platform/macos/on_request_agents.py``; Ivan's red test test_blackbox_sandbox_macos_previewsd.py).

Proven with the REAL sandbox and launchd, without starting anything: each prefix is probed with a
made-up service name under it. launchd answers 1102 (no such service) to an unsandboxed lookup and
the sandbox answers 1100 (refused) first, so the probe never starts a launch agent on the founder's
Mac (LES-120). 3 runs (LES-138).
"""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import on_request_agents, profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
REFUSED, UNKNOWN = "1100", "1102"
LOOK_UP = """import ctypes, sys
system = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
port = ctypes.c_uint(0)
print(" ".join(str(system.bootstrap_look_up(ctypes.c_uint.in_dll(system, "bootstrap_port"), name.encode(), ctypes.byref(port)))
               for name in sys.argv[1:]))
"""
PROBES = [agent.prefix + "blackbox-probe" for agent in on_request_agents.ON_REQUEST_AGENTS]


@REAL
@pytest.mark.parametrize("run", range(3))
def test_every_on_request_agent_is_refused_inside_the_sandbox(tmp_path, run):
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    inside = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), sys.executable, "-I", "-c", LOOK_UP, *PROBES],
                            capture_output=True, text=True, timeout=60, check=True).stdout.split()
    outside = subprocess.run([sys.executable, "-I", "-c", LOOK_UP, *PROBES], capture_output=True, text=True, timeout=60,
                             check=True).stdout.split()
    assert outside == [UNKNOWN] * len(PROBES), "the control: launchd itself only says there is no such service"
    assert inside == [REFUSED] * len(PROBES)


@pytest.mark.skipif(sys.platform != "darwin", reason="the launch agents' plists are on macOS")
def test_each_prefix_covers_every_mach_service_its_launch_agent_declares():
    """Drift: on this Mac's own plists. A service outside its prefix would stay reachable."""
    uncovered, seen = [], 0
    for agent in on_request_agents.ON_REQUEST_AGENTS:
        plist = Path(on_request_agents.LAUNCH_AGENTS) / f"{agent.label}.plist"
        if not plist.is_file():
            continue   # this macOS does not ship it; the prefix still refuses it if a later one does
        seen += 1
        services = plistlib.loads(plist.read_bytes()).get("MachServices", {})
        uncovered += [name for name in services if not name.startswith(agent.prefix)]
    assert seen and not uncovered, uncovered


def test_the_profile_refuses_every_listed_prefix():
    text = macos_profile.render(build([], [], [], "/x/canary"), "", Allowances())
    rule = next(line for line in text.splitlines() if "global-name-prefix" in line and on_request_agents.KIND in line)
    assert all(f'(global-name-prefix "{agent.prefix}")' in rule for agent in on_request_agents.ON_REQUEST_AGENTS)
    assert rule.startswith("(deny mach-lookup")
