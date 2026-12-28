"""An agent's ``sudo`` with piped or redirected input is refused before anyone is asked (BB-456).

Live, macOS: ``printf '…' | sudo tee /etc/some-file`` was asked, allowed once and given the password; the file was left
empty and the agent was told it had worked. The go-between hands on the command's words only, and the administrator's
command starts with no input, so what was piped in was lost, and the question never showed it.

Contracts, through each system's real ``sudo`` stand-in, the real client and a stand-in dashboard that counts what it is
asked: input that holds anything, or may still, is refused in plain words and Blackbox is never asked; a command with no
input is asked as before, word for word.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading

import pytest

from plugins.blackbox.agent_hooks.protect import sandbox_errors
from plugins.blackbox.shields.files.sandbox import packages
from plugins.blackbox.shields.files.sandbox.platform.linux import shims as linux
from plugins.blackbox.shields.files.sandbox.platform.macos import shims as macos

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the POSIX sudo stand-ins")


@pytest.fixture()
def dashboard():
    """A stand-in dashboard; ``.asked`` holds the words of every request to run something."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def _answer(self, status, body):
            data = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._answer(404, {})   # "is Blackbox there?": the job read of no job

        def do_POST(self):
            self.server.asked.append(json.loads(self.rfile.read(int(self.headers["content-length"])))["argv"])
            self._answer(200, {"exit": 0, "out": "ran\n", "err": ""})

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.asked = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture(params=[macos, linux], ids=["macos", "linux"])
def agent(request, tmp_path, dashboard):
    """The agent's shell environment: the system's ``sudo`` stand-in first on PATH, its client beside it."""
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / packages.CLIENT_NAME).write_bytes(packages._CLIENT.read_bytes())
    (tools / "sudo").write_text(request.param.sudo_shim(str(tools), sys.executable, f"http://127.0.0.1:{dashboard.server_port}"),
                                encoding="utf-8")
    (tools / "sudo").chmod(0o755)
    (tmp_path / "text").write_text("a line\n", encoding="utf-8")
    return {"cwd": tmp_path, "env": {"PATH": f"{tools}:/usr/bin:/bin", "HOME": str(tmp_path)}}


def _shell(agent, command, **given):
    return subprocess.run(["/bin/sh", "-c", command], **{"stdin": subprocess.DEVNULL, **given}, **agent, capture_output=True,
                          text=True, timeout=30, check=False)


@pytest.mark.parametrize("command", [
    "printf 'a line\\n' | sudo tee /etc/some-file",
    "echo '127.0.0.1 example.test' | sudo tee -a /etc/hosts",
    "sudo tee /etc/some-file < text",
    "sudo tee /etc/some-file <<'END'\na line\nEND",
    "cat text | { sudo tee /etc/some-file; }",
])
def test_input_given_to_an_administrators_command_is_refused_before_anyone_is_asked(agent, dashboard, command):
    done = _shell(agent, command)
    assert dashboard.asked == [] and done.returncode != 0
    assert "piped or redirected input" in done.stderr and "Nothing was run" in done.stderr
    assert "a line" not in done.stderr and "example.test" not in done.stderr, "the input may hold a secret"


def test_input_that_may_still_come_is_refused_and_the_agent_is_told_how_to_give_none(agent, dashboard):
    process = subprocess.Popen(["/bin/sh", "-c", "sudo launchctl list"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, **agent)
    try:
        code = process.wait(timeout=30)   # its input stays open and silent the whole time
        said = process.stderr.read()
    finally:
        process.kill()
        process.communicate()
    assert dashboard.asked == [] and code != 0
    assert "Nothing was run" in said and "</dev/null" in said


@pytest.mark.parametrize("command", ["sudo launchctl list", ": | sudo launchctl list", "sudo launchctl list <&-"],
                         ids=["no input", "an empty pipe", "input closed"])
def test_a_command_with_no_input_is_asked_as_before(agent, dashboard, command):
    done = _shell(agent, command)
    assert dashboard.asked == [["launchctl", "list"]] and (done.returncode, done.stdout) == (0, "ran\n"), done.stderr


def test_the_refusal_is_read_as_the_sandboxs_own(agent):
    """The hook after the call names it to the agent and the person like every stand-in's refusal."""
    command = "printf x | sudo tee /etc/some-file"
    found = sandbox_errors.refusals(_shell(agent, command).stderr)
    assert [each.name for each in found] == ["sudo with piped or redirected input"]
