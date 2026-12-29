"""File Shield's page says what blocking the clipboard really does on this Linux machine.

Below kernel 6.12 the sandbox hides the X server's socket file but can not close its abstract socket, so a blocked agent
still read the copied text while the page said such a read fails. The live test runs the real launcher against a stand-in
for that socket and holds the page's words to what the agent reaches.
"""

from __future__ import annotations

import functools
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox.permissions import Allowances, api
from plugins.blackbox.shields.files.sandbox.permissions.catalogue import BY_ID
from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile
from tests.plugins._blackbox_linux_live import live_launcher

X_SERVER = "0000000000000000: 00000002 00000000 00010000 0001 01 4242 @/tmp/.X11-unix/X0\n"
OTHER = "0000000000000000: 00000002 00000000 00010000 0001 01 4243 /run/user/1000/bus\n"


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """``machine(abstract, sockets)``: what the launcher's probe and the kernel's socket list answer."""
    def set_to(abstract, sockets):
        listed = tmp_path / "unix"
        if sockets is not None:
            listed.write_text(sockets, encoding="utf-8")
        monkeypatch.setattr(probe, "UNIX_SOCKETS", str(listed))
        monkeypatch.setattr(probe, "probe", lambda: {"abstract_sockets": abstract} if abstract else {})
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    return set_to


def test_an_x11_desktop_below_6_12_is_told(machine):
    machine("reachable", OTHER + X_SERVER)
    assert probe.still_open("clipboard") == probe.CLIPBOARD_OPEN_X11
    assert probe.still_open("docker") == "", "the words are the clipboard's only"


def test_a_wayland_desktop_running_an_x_server_is_not_called_an_x11_desktop(machine, tmp_path):
    machine("reachable", X_SERVER)
    (tmp_path / "wayland-0").touch()
    assert probe.still_open("clipboard") == probe.CLIPBOARD_OPEN_XWAYLAND


def test_a_socket_list_that_can_not_be_read_is_told_too(machine):
    machine("reachable", None)
    assert probe.still_open("clipboard")


@pytest.mark.parametrize("abstract, sockets", [("landlock-scope", X_SERVER), ("reachable", OTHER), ("", X_SERVER)],
                         ids=["kernel 6.12 or newer", "no X server", "no launcher"])
def test_nothing_is_said_where_blocking_closes_it(machine, abstract, sockets):
    machine(abstract, sockets)
    assert probe.still_open("clipboard") == ""


def _while_blocked() -> dict[str, str]:
    return {row["id"]: row["when_blocked"] for row in api.view()["permissions"]}


def test_the_page_says_it_in_place_of_the_general_words(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    monkeypatch.setattr(sandbox.platform, "still_open", lambda permission: "left open here" if permission == "clipboard" else "")
    said = _while_blocked()
    assert said["clipboard"] == "left open here" and said["docker"] == BY_ID["docker"].when_blocked
    monkeypatch.setattr(sandbox.platform, "still_open", lambda _permission: "")
    assert _while_blocked()["clipboard"] == BY_ID["clipboard"].when_blocked


@pytest.fixture
def home(monkeypatch):
    """A home under the person's passwd home, as a real install's is; removed after."""
    base = Path(os.path.realpath(tempfile.mkdtemp(prefix=".blackbox-clipboard-test-", dir=pwd.getpwuid(os.getuid()).pw_dir)))
    for name, value in (("HOME", base), ("HERMES_HOME", base / ".hermes"), ("BLACKBOX_HOME", base / ".hermes" / "blackbox")):
        monkeypatch.setenv(name, str(value))
    yield base
    shutil.rmtree(base, ignore_errors=True)


def test_the_page_warns_exactly_where_a_blocked_agent_reaches_the_x_server(home, monkeypatch):
    launcher = live_launcher()
    monkeypatch.setattr(probe, "probe", functools.partial(probe.probe, launcher))
    name = f"\0/tmp/.X11-unix/X{40000 + os.getpid() % 20000}"
    policy = home / ".hermes" / "blackbox" / "sandbox" / "agent.policy"   # the launcher takes a policy from there only
    policy.parent.mkdir(parents=True)
    policy.write_text(profile.render(sandbox.policy(ShieldMode(enabled=True)), "sha256:00", home=str(home),
                                     allowances=Allowances(refused=frozenset({"clipboard"}))), encoding="utf-8")
    script = f"import socket; socket.socket(socket.AF_UNIX).connect({name!r}); print('reached')"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(name)
        server.listen()
        subprocess.run([sys.executable, "-c", script], check=True, timeout=30)   # the control: reachable outside
        done = subprocess.run([launcher, "run", "--policy", str(policy), "--", sys.executable, "-c", script], cwd=str(home),
                              capture_output=True, text=True, timeout=60, check=False)
        warned = bool(probe.still_open("clipboard"))
    assert ("reached" in done.stdout) == warned, (done.stdout, done.stderr)
    assert warned or "PermissionError" in done.stderr, done.stderr
