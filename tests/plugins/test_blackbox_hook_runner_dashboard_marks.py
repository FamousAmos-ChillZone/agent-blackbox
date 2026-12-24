"""The hook runner proves an undumpable dashboard by its listening socket's kernel marks (BB-LINUX-PENDING-027e91).

Live round 2026-12-24 (fresh Ubuntu 24.04.5, Blackbox 1.10.0): every agent hook on Linux said "the dashboard did
not answer (UnprovenDashboard); judging here". The runner's DEC-176 proof asked who holds the dashboard's listening
socket by reading /proc/<pid>/fd, but the dashboard makes itself undumpable (kernel.process_guard), so the answer
was always could-not-tell and hooks never got the dashboard's verdict.

Contracts:
* the dashboard records each of its listening sockets' inode and SO_COOKIE (the kernel's id of a socket, unique for
  the whole boot) beside its pid; on Linux these come from its own socket objects, so undumpable stays on;
* the runner's lookup reads ``(inode, cookie, uid)`` of every loopback listener on the port from one sock_diag dump,
  no descriptors read, and the proof holds when they are exactly the recorded sockets, all made by this user;
* a squatter's socket (another cookie), a second listener beside the dashboard's, another user's socket: not ours;
  no listener: could-not-tell; a record with no marks (macOS, an older dashboard) is proven by pid, as before;
* on Linux, a real undumpable listener in a child process: the fd lookup can not name it, the marks prove it.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import textwrap

import pytest

from plugins.blackbox.agent_hooks.protect import identity
from plugins.blackbox.agent_hooks.protect.platform import linux as lookup

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="sock_diag, SO_COOKIE and prctl are Linux's")

PORT = 9700
OURS = frozenset({(4711, 0x1_0000_2222)})


class _Lookup:
    """This OS's lookup module as the runner loads it: the fd lookup an undumpable dashboard defeats, and the marks."""

    def __init__(self, marks):
        self.marks = marks

    def listening_owner(self, port):
        return None   # the dashboard is undumpable: its descriptors can not be read

    def listening_marks(self, port):
        return self.marks


@pytest.fixture
def runner(monkeypatch):
    def prove(marks, recorded=(424242, 77, OURS)):
        monkeypatch.setattr(identity, "_lookup_module", lambda: _Lookup(marks))
        monkeypatch.setattr(identity, "_this_os", lambda: "linux")
        monkeypatch.setattr(identity, "_recorded", lambda port: recorded)
        body: dict = {}
        try:
            identity.prove_dashboard(f"http://127.0.0.1:{PORT}", body=body)
        except identity.UnprovenDashboard as unproven:
            return unproven.args[0], body
        return "proven", body
    return prove


def test_an_undumpable_dashboard_is_proven_by_its_sockets_marks(runner):
    """Red on 1.10.0: the fd lookup answers None for an undumpable dashboard, so every hook was judged here."""
    assert runner({(4711, 0x1_0000_2222, os.getuid())}) == ("proven", {})


@pytest.mark.parametrize("seen, reason", [
    ({(9999, 0x1_0000_2222, os.getuid())}, identity.NOT_OURS),            # another socket (another inode)
    ({(4711, 0x5555, os.getuid())}, identity.NOT_OURS),                   # a squatter's socket after the dashboard stopped
    ({(4711, 0x1_0000_2222, os.getuid()), (4712, 0x6666, os.getuid())}, identity.NOT_OURS),   # a second listener beside ours
    ({(4711, 0x1_0000_2222, os.getuid() + 1)}, identity.NOT_OURS),        # made by another user
    (set(), identity.COULD_NOT_TELL),                                      # nobody listens
])
def test_any_other_listener_is_not_the_dashboard(runner, seen, reason):
    answer, body = runner(seen)
    assert (answer, body) == (reason, {identity.UNPROVEN_KEY: reason})


def test_a_record_with_no_marks_is_proven_by_pid_as_before(runner, monkeypatch):
    """macOS and a dashboard older than this record no marks: the pid path decides, and here it can not tell."""
    assert runner({(4711, 0x1_0000_2222, os.getuid())}, recorded=(424242, 77, None))[0] == identity.COULD_NOT_TELL


def test_a_reply_s_cookie_and_uid_are_read_where_the_kernel_puts_them():
    raw = socket.inet_pton(socket.AF_INET, "127.0.0.1")
    body = struct.pack("=BBBB", socket.AF_INET, lookup.TCP_LISTEN, 0, 0) + struct.pack("!HH", PORT, 0) + raw + b"\0" * 12 + b"\0" * 16
    body += struct.pack("=I", 1) + struct.pack("=II", 0x2222, 0x1)          # interface, then the cookie's two halves
    body += struct.pack("=IIIII", 0, 0, 0, 1000, 4711)                       # expires, rqueue, wqueue, uid, inode
    message = struct.pack("=IHHII", 16 + len(body), lookup.SOCK_DIAG_BY_FAMILY, 2, 1, 0) + body
    assert lookup.marks_in_reply(message, PORT) == ({(4711, 0x1_0000_2222, 1000)}, False)
    assert lookup.listeners_in_reply(message, PORT) == ({4711}, False)


def test_the_dashboard_records_its_sockets_marks_where_the_os_marks_them(tmp_path, monkeypatch):
    from plugins.blackbox.dashboard import command
    from plugins.blackbox.kernel import constants
    monkeypatch.setattr(constants, "blackbox_home", lambda: tmp_path)
    with socket.socket() as listening:
        listening.bind(("127.0.0.1", 0))
        listening.listen(1)
        command.record_dashboard(9711, [listening])
        row = json.loads((tmp_path / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_text(encoding="utf-8"))
        if sys.platform.startswith("linux"):
            cookie = struct.unpack("=Q", listening.getsockopt(socket.SOL_SOCKET, 57, 8))[0]
            assert row["listeners"] == [{"inode": os.fstat(listening.fileno()).st_ino, "cookie": cookie}]
        else:
            assert "listeners" not in row


UNDUMPABLE_LISTENER = textwrap.dedent("""
    import ctypes, json, os, socket, struct, sys
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)   # PR_SET_DUMPABLE 0, as kernel.process_guard does
    cookie = struct.unpack("=Q", sock.getsockopt(socket.SOL_SOCKET, 57, 8))[0]
    print(json.dumps({"port": sock.getsockname()[1], "inode": os.fstat(sock.fileno()).st_ino, "cookie": cookie}), flush=True)
    sys.stdin.read()
""")


@linux_only
def test_a_real_undumpable_listener_is_proven_by_the_kernels_marks_and_never_by_its_descriptors(monkeypatch):
    """The real kernel: a child process listens and makes itself undumpable, as the dashboard does. Reading
    descriptors can not name it; the sock_diag marks equal the ones it recorded, so the proof holds."""
    child = subprocess.Popen([sys.executable, "-c", UNDUMPABLE_LISTENER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        said = json.loads(child.stdout.readline())
        assert lookup.listening_owner(said["port"]) is None, "an undumpable listener's descriptors were read"
        assert lookup.listening_marks(said["port"]) == {(said["inode"], said["cookie"], os.getuid())}
        monkeypatch.setattr(identity, "_recorded", lambda port: (child.pid, None, frozenset({(said["inode"], said["cookie"])})))
        monkeypatch.setattr(identity, "_lookup_module", lambda: lookup)
        identity.prove_dashboard(f"http://127.0.0.1:{said['port']}")
    finally:
        child.communicate("", timeout=30)
