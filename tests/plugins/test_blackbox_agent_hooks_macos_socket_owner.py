"""Who holds a loopback socket on macOS: ``listening_owner(port)`` and ``connection_owner(client_port,
server_port)`` in the agent observer's macOS module (LOOP-001 cycle 28, DEC-176 for the Engine Lead:
the hook runner takes a verdict only from Blackbox's own dashboard, and the dashboard names the
process that asks). libproc over this user's processes; None means could not tell.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys

import pytest

from plugins.blackbox.agent_hooks.observe.platform import macos as observe_macos

MAC = pytest.mark.skipif(sys.platform != "darwin", reason="libproc is macOS's")
CLIENT = """import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
print(s.getsockname()[1], flush=True)
time.sleep(30)
"""
PROBE = r"""
#include <libproc.h>
#include <sys/proc_info.h>
#include <stddef.h>
#include <stdio.h>
int main(void) {
  printf("%zu %zu %zu %zu %zu %zu\n", sizeof(struct socket_fdinfo), sizeof(struct proc_fdinfo),
         offsetof(struct socket_fdinfo, psi.soi_kind),
         offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport),
         offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport),
         offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_state));
  return 0;
}
"""


@pytest.fixture
def listener():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    yield server
    server.close()


@MAC
def test_the_listening_process_of_this_user_is_named(listener):
    assert observe_macos.listening_owner(listener.getsockname()[1]) == os.getpid()


@MAC
def test_a_port_nobody_listens_on_names_no_one(listener):
    port = listener.getsockname()[1]
    listener.close()
    assert observe_macos.listening_owner(port) is None


@MAC
def test_the_client_end_of_a_connection_is_named_not_the_server(listener):
    port = listener.getsockname()[1]
    client = subprocess.Popen([sys.executable, "-c", CLIENT, str(port)], stdout=subprocess.PIPE, text=True)
    try:
        accepted, _ = listener.accept()
        client_port = int(client.stdout.readline())
        assert observe_macos.connection_owner(client_port, port) == client.pid
        assert observe_macos.connection_owner(client_port, port + 1 if port < 65535 else port - 1) is None
        accepted.close()
    finally:
        client.kill()
        client.wait()


@MAC
def test_the_struct_layout_matches_this_mac_s_sdk(tmp_path):
    """The offsets are libproc's ABI: a compiled probe against the SDK must agree (else the reads are wrong)."""
    if not shutil.which("cc"):
        pytest.skip("no C compiler to read the SDK's layout")
    (tmp_path / "probe.c").write_text(PROBE, encoding="utf-8")
    built = subprocess.run(["cc", "-o", str(tmp_path / "probe"), str(tmp_path / "probe.c")], capture_output=True, check=False)
    if built.returncode != 0:
        pytest.skip("the SDK headers are not installed")
    measured = [int(word) for word in subprocess.run([str(tmp_path / "probe")], capture_output=True, text=True, check=True).stdout.split()]
    assert measured == [observe_macos._SOCKET_FDINFO_SIZE, observe_macos._PROC_FDINFO_SIZE, observe_macos._SOI_KIND_AT,
                        observe_macos._LPORT_AT, observe_macos._FPORT_AT, observe_macos._TCP_STATE_AT]


LISTEN6 = """import socket, sys, time
s = socket.socket(socket.AF_INET6)
s.bind(("::1", int(sys.argv[1]))); s.listen(1); print("up", flush=True)
time.sleep(30)
"""


@MAC
def test_two_listeners_on_the_same_port_name_no_one(listener):
    """Cycle 28 review: a second process of this user on [::1] at the dashboard's port was named as its
    owner. Which one answers can not be told, so neither is."""
    port = listener.getsockname()[1]
    other = subprocess.Popen([sys.executable, "-c", LISTEN6, str(port)], stdout=subprocess.PIPE, text=True)
    try:
        if other.stdout.readline().strip() != "up":
            pytest.skip("::1 is not available here")
        assert observe_macos.listening_owner(port) is None
    finally:
        other.kill()
        other.wait()
