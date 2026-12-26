"""``blackbox setup`` on a machine that already has Blackbox uses the node installed there (BB-249, BB-LINUX-058).

The one-line installer keeps the DKG node in its checkout (``<install root>/.dkg``) and names it in config.yaml.
Setup always handed the installer ``<Blackbox home>/node`` instead: it found nothing there, took the next port and
set up a second node. These tests run ``cmd_setup`` and give what it hands over to the REAL installer, loaded up
to its ``main``, with a stand-in node answering on the recorded port.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import threading
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins.blackbox import setup

INSTALLER = Path(setup.__file__).with_name("blackbox-install.sh")
MARKER = "blackbox-process-limits.json"


@pytest.fixture
def node_port():
    """A stand-in for the running node: it answers ``/api/status``."""
    class Status(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Status)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


class Machine:
    """A home folder with a Hermes home, and ``blackbox setup`` run in it up to the installer's start."""

    def __init__(self, tmp_path, monkeypatch):
        self.home, self.env = tmp_path / "person", {}
        self.hermes = self.home / ".hermes"
        self.blackbox = self.hermes / "blackbox"
        self.checkout = self.home / "agent-blackbox"
        self.blackbox.mkdir(parents=True)
        for name, value in {"HOME": self.home, "HERMES_HOME": self.hermes, "BLACKBOX_HOME": self.blackbox}.items():
            monkeypatch.setenv(name, str(value))
        for name in ("BLACKBOX_DKG_PORT", "BLACKBOX_DKG_HOME", "BLACKBOX_INSTALL_DIR", "BLACKBOX_DKG_STORE_URL"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setattr(setup, "_hermes_bin", lambda: "/x/hermes")
        monkeypatch.setattr("plugins.blackbox.setup.sync_profile.configure", lambda args: None)
        monkeypatch.setattr(setup.subprocess, "run",
                            lambda command, env, **kw: self.env.update(env) or SimpleNamespace(returncode=0))

    def node(self, folder: Path, *, marker: bool = True) -> Path:
        folder.mkdir(parents=True)
        (folder / "config.json").write_text(json.dumps({"name": "agent-blackbox"}), encoding="utf-8")
        if marker:
            (folder / MARKER).write_text("{}", encoding="utf-8")
        return folder

    def records(self, **entry) -> None:
        text = json.dumps({"plugins": {"entries": {"blackbox": {key: str(value) for key, value in entry.items()}}}})
        (self.hermes / "config.yaml").write_text(text, encoding="utf-8")   # JSON is YAML

    def setup(self) -> int:
        self.env.clear()
        return setup.cmd_setup(Namespace(store=None, setup_protect_new_agents=None))

    def installer(self, tmp_path) -> dict[str, str]:
        """What the real installer makes of the environment setup handed it: node folder, port, already running."""
        text = INSTALLER.read_text(encoding="utf-8")
        body, main = text.split('\nif [ "$BLACKBOX_REMOVE_SYSTEM_PROTECTION" = true ]; then\n', 1)
        assert main.rstrip().endswith('main "$@"')
        script = tmp_path / "installer-without-main.sh"
        script.write_text(body + """
BLACKBOX_DKG_ALREADY_RUNNING=false
check_blackbox_dkg_port >&2
printf 'home=%s\\nport=%s\\nrunning=%s\\nknown=%s\\n' "$BLACKBOX_DKG_HOME" "$BLACKBOX_DKG_PORT" \\
    "$BLACKBOX_DKG_ALREADY_RUNNING" "$(installed_node_home || echo none)"
""", encoding="utf-8")
        ran = REAL_RUN([shutil.which("bash"), str(script)], env=self.env, capture_output=True, text=True, timeout=60)
        assert ran.returncode == 0, ran.stdout + ran.stderr
        return dict(line.split("=", 1) for line in ran.stdout.splitlines() if "=" in line)


REAL_RUN = subprocess.run


@pytest.fixture
def machine(tmp_path, monkeypatch):
    return Machine(tmp_path, monkeypatch)


def test_setup_after_a_one_line_install_keeps_its_one_node_on_its_port(machine, node_port, tmp_path, capsys):
    node = machine.node(machine.checkout / ".dkg")
    machine.records(dkg_home=node, dkg_url=f"http://127.0.0.1:{node_port}")
    assert machine.setup() == 0
    said = capsys.readouterr().out
    assert str(node) in said and str(node_port) in said
    assert machine.installer(tmp_path) == {"home": str(node), "port": str(node_port), "running": "true", "known": str(node)}


def test_a_second_setup_keeps_the_node_the_first_one_made(machine, node_port, tmp_path):
    node = machine.node(machine.blackbox / "node" / ".dkg")
    machine.records(dkg_home=node, dkg_url=f"http://127.0.0.1:{node_port}")
    assert machine.setup() == 0
    assert machine.installer(tmp_path) == {"home": str(node), "port": str(node_port), "running": "true", "known": str(node)}


@pytest.mark.parametrize("recorded", [None, "gone"])
def test_with_no_node_installed_setup_makes_the_one_in_blackboxs_home(machine, recorded, capsys):
    if recorded:
        machine.records(dkg_home=machine.checkout / ".dkg", dkg_url="http://127.0.0.1:9320")
    assert machine.setup() == 0
    assert machine.env["BLACKBOX_INSTALL_DIR"] == str(machine.blackbox / "node")
    assert "BLACKBOX_DKG_PORT" not in machine.env
    assert str(machine.blackbox / "node" / ".dkg") in capsys.readouterr().out


def test_a_node_being_moved_out_of_its_checkout_is_not_taken_up_again(machine):
    """The move onto another Hermes copies the node to Blackbox's home and, across disks, keeps the old folder
    while config.yaml still names it; that checkout is retired right after setup."""
    old = machine.node(machine.checkout / ".dkg")
    machine.node(machine.blackbox / "node" / ".dkg")
    machine.records(dkg_home=old, dkg_url="http://127.0.0.1:9320")
    (machine.blackbox / "moving-from").write_text(f"{machine.checkout}\n", encoding="utf-8")
    assert machine.setup() == 0
    assert machine.env["BLACKBOX_INSTALL_DIR"] == str(machine.blackbox / "node")


def test_a_port_the_person_names_wins(machine, monkeypatch):
    node = machine.node(machine.checkout / ".dkg")
    machine.records(dkg_home=node, dkg_url="http://127.0.0.1:9320")
    monkeypatch.setenv("BLACKBOX_DKG_PORT", "9333")
    assert machine.setup() == 0
    assert machine.env["BLACKBOX_DKG_PORT"] == "9333"


def test_a_node_blackbox_did_not_set_up_stops_setup_before_any_change(machine, capsys):
    node = machine.node(machine.home / "my-node", marker=False)
    machine.records(dkg_home=node, dkg_url="http://127.0.0.1:9400")
    assert machine.setup() == 1
    assert machine.env == {}, "the installer never ran"
    assert str(node) in capsys.readouterr().out and not (machine.blackbox / "engine-link").exists()


def test_settings_that_can_not_be_read_stop_setup_instead_of_a_second_node(machine, capsys):
    machine.node(machine.checkout / ".dkg")
    (machine.hermes / "config.yaml").write_text("plugins: [unclosed\n", encoding="utf-8")
    assert machine.setup() == 1
    assert machine.env == {} and str(machine.hermes / "config.yaml") in capsys.readouterr().out
    assert sorted(path.name for path in machine.hermes.iterdir()) == ["blackbox", "config.yaml"], "nothing was written"


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a folder this user can not open")
def test_a_node_folder_that_can_not_be_opened_stops_setup(machine, capsys):
    node = machine.node(machine.checkout / ".dkg")
    machine.records(dkg_home=node, dkg_url="http://127.0.0.1:9320")
    node.chmod(0)
    try:
        assert machine.setup() == 1
    finally:
        node.chmod(0o700)
    assert machine.env == {} and str(node) in capsys.readouterr().out
