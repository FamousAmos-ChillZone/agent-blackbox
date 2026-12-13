"""The hook sender's connection found by one kernel lookup on Linux (BB-058).

The dashboard checks that a hook event came over a connection the agent's own hook runner holds.
psutil lists every TCP socket of the machine to answer it (about 6 ms per thousand rows);
``holds_connection`` asks the kernel once, by ``NETLINK_SOCK_DIAG``, for the exact loopback
connection (sender port to dashboard port) and looks for its inode among the runner's own
descriptors.

Contracts:
* the request names exactly that connection (family, TCP, ports in network order, the loopback
  address on both ends, no cookie) and is a lookup, not a dump;
* a reply's inode is read from its inet_diag_msg; an error reply (no such socket) is None;
* on Linux: a real loopback connection is held by this process and not by another, a port nobody
  connected from is "could not tell" (None, so psutil decides), and a lookup stays fast with many
  sockets open.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import time

import pytest

from plugins.blackbox.agent_hooks.observe.platform import linux

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="NETLINK_SOCK_DIAG is Linux's")


def test_the_request_names_exactly_the_loopback_connection():
    raw = linux.sock_diag_request(socket.AF_INET, 40001, 9700, "127.0.0.1", sequence=7)
    length, kind, flags, sequence, _pid = struct.unpack_from("=IHHII", raw)
    assert (length, kind, flags, sequence) == (len(raw), linux.SOCK_DIAG_BY_FAMILY, linux.NLM_F_REQUEST, 7), "a lookup, never a dump"
    family, protocol = raw[16], raw[17]
    assert (family, protocol) == (socket.AF_INET, 6)
    sport, dport = struct.unpack_from("!HH", raw, 24)
    assert (sport, dport) == (40001, 9700)
    assert raw[28:32] == socket.inet_aton("127.0.0.1") and raw[44:48] == socket.inet_aton("127.0.0.1")
    assert struct.unpack_from("=II", raw, 64) == (linux.INET_DIAG_NOCOOKIE, linux.INET_DIAG_NOCOOKIE)
    v6 = linux.sock_diag_request(socket.AF_INET6, 1, 2, "::1")
    assert v6[28:44] == socket.inet_pton(socket.AF_INET6, "::1")


def test_a_replys_inode_is_read_and_an_error_reply_is_none():
    inode = 424242
    message = struct.pack("=BBBB", socket.AF_INET, 1, 0, 0) + b"\0" * 48 + struct.pack("=IIIII", 0, 0, 0, 1000, inode)
    reply = struct.pack("=IHHII", 16 + len(message), linux.SOCK_DIAG_BY_FAMILY, 0, 1, 0) + message
    assert linux.sock_diag_inode(reply) == inode
    error = struct.pack("=IHHII", 36, linux.NLMSG_ERROR, 0, 1, 0) + struct.pack("=i", -2) + b"\0" * 16
    assert linux.sock_diag_inode(error) is None
    assert linux.sock_diag_inode(reply[:40]) is None, "a cut reply is not an answer"
    listening = struct.pack("=BBBB", socket.AF_INET, 10, 0, 0) + b"\0" * 48 + struct.pack("=IIIII", 0, 0, 0, 1000, inode)
    reply = struct.pack("=IHHII", 16 + len(listening), linux.SOCK_DIAG_BY_FAMILY, 0, 1, 0) + listening
    assert linux.sock_diag_inode(reply) is None, "a LISTENING socket on that port says nothing about the runner"


def test_bad_input_is_could_not_tell():
    assert linux.holds_connection(0, 1, 2) is None
    assert linux.holds_connection(os.getpid(), 0, 9700) is None


@linux_only
def test_a_real_loopback_connection_is_held_by_this_process():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.create_connection(server.getsockname())
    accepted, _ = server.accept()
    try:
        sender_port, dashboard_port = client.getsockname()[1], server.getsockname()[1]
        assert linux.holds_connection(os.getpid(), sender_port, dashboard_port) is True
        assert linux.holds_connection(os.getppid(), sender_port, dashboard_port) in (False, None), "another process does not hold it"
        unused = socket.socket()
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]
        unused.close()
        assert linux.holds_connection(os.getpid(), port, dashboard_port) is None, "no such connection: psutil decides"
    finally:
        for sock in (client, accepted, server):
            sock.close()


@linux_only
def test_the_lookup_stays_fast_with_many_sockets_open():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(512)
    clients, accepted = [], []
    try:
        for _ in range(400):
            clients.append(socket.create_connection(server.getsockname()))
            accepted.append(server.accept()[0])
        sender_port = clients[-1].getsockname()[1]
        started = time.perf_counter()
        for _ in range(20):
            assert linux.holds_connection(os.getpid(), sender_port, server.getsockname()[1]) is True
        each_ms = (time.perf_counter() - started) * 1000 / 20
        assert each_ms < 5, f"{each_ms:.2f} ms per lookup with 800 sockets open"
    finally:
        for sock in clients + accepted + [server]:
            sock.close()
