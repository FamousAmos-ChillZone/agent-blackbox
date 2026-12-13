"""The launcher closes the session servers the agent's own environment names (LOOP-001 cycle 33,
Owen's review of the session-server list; gaps G30.1 and G30.2; ``platform/macos/env_sockets.py``).

An agent started inside a tmux, screen, Neovim, kitty, WezTerm or VS Code terminal inherits the
address of that server, wherever it is (``tmux -S``, ``SCREENDIR``, ``--listen``). Red on the base
7e499854b7: the agent typed into a screen session at a custom ``SCREENDIR``, and connected to the
socket ``$NVIM`` named. Every case runs the REAL launcher, with an outside control (LES-165) and 3
runs (LES-138). The sockets and sessions are the test's own, in its own folder.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.launch import env_sockets
from tests.waiting import wait_until

SCREEN = "/usr/bin/screen"
REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
CONNECT = """import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1]); print("open")
except OSError as error:
    print("refused" if error.errno == 1 else f"error {error.errno}")
"""


def _profile(tmp_path, allowances: Allowances = Allowances()) -> Path:
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    path = profiles / "codex.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances), encoding="utf-8")
    return path


def _launch(profile: Path, environment: dict, *argv: str):
    launch = ["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.RUNNER} "$@"', "launcher", str(profile), *argv]
    return subprocess.run(launch, env=environment, capture_output=True, text=True, timeout=60, check=False)


def _serve(path: Path) -> socket.socket:
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.listen(16)
    threading.Thread(target=lambda: [server.accept()[0].close() for _ in range(16)], daemon=True).start()
    return server


@REAL
@pytest.mark.parametrize("variable", ["NVIM", "WEZTERM_UNIX_SOCKET", "VSCODE_IPC_HOOK_CLI", "VSCODE_GIT_IPC_HANDLE", "TMUX", "KITTY_LISTEN_ON"])
@pytest.mark.parametrize("ports", [False, True], ids=["plain", "local-ports-blocked"])
def test_a_socket_the_agent_s_environment_names_is_refused_inside_and_open_outside(tmp_path, variable, ports):
    # A socket path is at most 104 bytes on macOS: a short folder of the test's own, named like no
    # server's default place, removed after.
    folder = Path(os.path.realpath(tempfile.mkdtemp(prefix="bb env ", dir="/private/tmp")))   # no-tmp: ok — a socket path must be short
    sock = folder / "s"
    server = _serve(sock)
    try:
        value = {"TMUX": f"{sock},4242,0", "KITTY_LISTEN_ON": f"unix:{sock}"}.get(variable, str(sock))
        environment = {**os.environ, variable: value}
        outside = subprocess.run([sys.executable, "-c", CONNECT, str(sock)], capture_output=True, text=True, timeout=30, check=True)
        assert outside.stdout.split() == ["open"], "the server answers without the sandbox (the control)"
        profile = _profile(tmp_path, Allowances(refused=frozenset({"local-ports"})) if ports else Allowances())
        for _ in range(3):
            inside = _launch(profile, environment, sys.executable, "-c", CONNECT, str(sock))
            assert inside.stdout.split() == ["refused"], (variable, inside.stdout, inside.stderr)
        assert _launch(profile, {k: v for k, v in os.environ.items() if k != variable}, sys.executable, "-c", CONNECT, str(sock)).stdout.split() == ["open"], \
            "named by no variable, a socket outside every server's place stays open: the refusal comes from the environment"
    finally:
        server.close()
        shutil.rmtree(folder, ignore_errors=True)


@REAL
@pytest.mark.skipif(not os.access(SCREEN, os.X_OK), reason="Apple's screen")
def test_an_agent_in_a_screen_session_at_a_custom_place_can_not_type_into_it(tmp_path):
    screens = Path(os.path.realpath(tmp_path)) / "custom-screens"
    screens.mkdir(mode=0o700)
    session = f"bbenv{os.getpid()}"
    base = {**os.environ, "SCREENDIR": str(screens)}
    subprocess.run([SCREEN, "-dmS", session, "/bin/sh"], env=base, check=True, timeout=30)
    try:
        wait_until(lambda: any(screens.iterdir()), timeout=10, what="the screen session's FIFO")
        sty = next(screens.iterdir()).name
        environment = {**base, "STY": sty}
        profile = _profile(tmp_path)
        inside, outside = tmp_path / "typed-from-the-agent", tmp_path / "typed-by-the-person"
        for _ in range(3):
            done = _launch(profile, environment, SCREEN, "-S", session, "-p", "0", "-X", "stuff", f"touch {inside}\n")
            assert done.returncode != 0, done
        subprocess.run([SCREEN, "-S", session, "-p", "0", "-X", "stuff", f"touch {outside}\n"], env=base, check=True, timeout=30)
        wait_until(outside.exists, timeout=10, what="the person's own screen command (the outside control)")
        assert not inside.exists(), "the agent typed into the screen session its terminal runs in"
    finally:
        subprocess.run([SCREEN, "-S", session, "-X", "quit"], env=base, capture_output=True, timeout=30, check=False)


@REAL
def test_a_named_path_that_can_not_be_written_safely_is_said_and_the_agent_still_starts(tmp_path):
    done = _launch(_profile(tmp_path), {**os.environ, "NVIM": '/tmp/x"y'}, "/usr/bin/true")   # no-tmp: ok — never created, only named
    assert done.returncode == 0, done.stderr
    assert f"blackbox: {env_sockets.UNCLOSED}" in done.stderr


@REAL
def test_a_quote_reached_through_a_link_is_said_and_never_written_into_the_profile(tmp_path):
    """Cycle 33 review (Medium): the check ran on the name given, the profile was built from the
    resolved path, and a link to a folder named ``real"x`` put a quote into the profile, which then
    failed to load. The RESOLVED path is what is checked."""
    folder = Path(os.path.realpath(tempfile.mkdtemp(prefix="bbq", dir="/private/tmp")))   # no-tmp: ok — a socket path must be short
    try:
        (folder / 'real"x').mkdir()
        (folder / "link").symlink_to(folder / 'real"x')
        done = _launch(_profile(tmp_path), {**os.environ, "TMUX": f"{folder}/link/s,1,0"}, "/usr/bin/true")
        assert done.returncode == 0, done.stderr
        assert f"blackbox: {env_sockets.UNCLOSED}" in done.stderr
    finally:
        shutil.rmtree(folder, ignore_errors=True)


@REAL
@pytest.mark.parametrize("through_link", [False, True], ids=["direct", "through-a-link"])
def test_a_socket_in_a_folder_that_can_not_be_entered_is_still_refused(tmp_path, through_link):
    """Cycle 33 review (Low): a mode-000 folder was skipped silently. Theo's review (Low): refused by a
    LINK's name, it would not hold, because Seatbelt matches the resolved path. The folder is now
    resolved with ``readlink -f``, which needs no entry. The agent opens it again inside the sandbox
    and is still refused, through the link too, 3 runs."""
    folder = Path(os.path.realpath(tempfile.mkdtemp(prefix="bbz", dir="/private/tmp")))   # no-tmp: ok — a socket path must be short
    link = Path(tempfile.mkdtemp(prefix="bbl", dir="/private/tmp")) / "l"   # no-tmp: ok — a socket path must be short
    link.symlink_to(folder)
    server = _serve(folder / "s")
    named = (link if through_link else folder) / "s"
    try:
        folder.chmod(0o000)
        reopen_then_connect = f"import os; os.chmod({str(folder)!r}, 0o755)\n" + CONNECT
        for _ in range(3):
            done = _launch(_profile(tmp_path), {**os.environ, "NVIM": str(named)}, sys.executable, "-c", reopen_then_connect, str(named))
            assert done.stdout.split() == ["refused"], (done.stdout, done.stderr)
            folder.chmod(0o000)
    finally:
        folder.chmod(0o755)
        server.close()
        shutil.rmtree(folder, ignore_errors=True)
        shutil.rmtree(link.parent, ignore_errors=True)


@REAL
def test_a_variable_naming_a_folder_never_closes_the_folder(tmp_path):
    """Theo's review (Low): TMUX=<project folder>,1,0 refused the folder itself. Only a socket, a FIFO
    or a path not there yet is refused."""
    project = Path(os.path.realpath(tmp_path)) / "project"
    project.mkdir()
    (project / "README").write_text("x", encoding="utf-8")
    done = _launch(_profile(tmp_path), {**os.environ, "TMUX": f"{project},1,0", "NVIM": str(project / "README")}, "/bin/ls", str(project))
    assert done.returncode == 0 and "README" in done.stdout, done.stderr


@REAL
def test_kitty_on_tcp_is_left_to_the_local_ports_permission(tmp_path):
    done = _launch(_profile(tmp_path), {**os.environ, "KITTY_LISTEN_ON": "tcp:localhost:9999"}, "/usr/bin/true")
    assert done.returncode == 0 and env_sockets.UNCLOSED not in done.stderr and env_sockets.UNRESOLVED not in done.stderr
