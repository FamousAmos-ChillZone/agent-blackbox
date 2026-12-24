"""Linux socket placement names a readable holder that starts and ends threads and child processes while it is read.

Live round 2026-12-24 (Ubuntu 24.04, snap Firefox): the paired dashboard tab raised the HIGH "owner key used from a
process that could not be placed" (``sdk.owner_key_unplaced``, pid 0) three times. Each time, every connection to
the dashboard was held by the readable main Firefox process. Only one of the three followed a lookup timeout. A
browser starts and ends threads and child processes all the time, and
``connections.connection_owner`` reads the holder in steps: the process list, each descriptor folder, the parent,
every thread's children. A thread that ended between the task listing and its ``children`` file, or a child that
ended between its status and its descriptors, made the whole answer could-not-tell. So did a child between its fork
and its exec, which still held the parent's descriptors. The owner key then read as an agent's.

Contracts:
* a holder that churns threads and children is named on every lookup (live, real kernel);
* an unreadable child that is no longer the holder's child on a fresh read has ended: it is not a reason to doubt;
* an unreadable child still listed stays could-not-tell (the C1 residual of the positive placement is unchanged).

Live tests open real sockets and ask the real kernel (Linux only). ``BLACKBOX_REQUIRE_SOCK_DIAG=1`` turns an early
skip into a failure on a bench (LES-257).
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys

import pytest

from plugins.blackbox.agent_hooks.observe.platform.linux import connections

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="sock_diag is Linux's")
LOOKUPS = 400

#: The holder: takes the connection's client end, keeps it from its children (close-on-exec, as a browser's sockets
#: are), then starts and ends threads and short-lived children without pause, the way a browser does.
CHURNING_HOLDER = """
import os, socket, sys, threading
held = socket.socket(fileno=int(sys.argv[1]))
os.set_inheritable(held.fileno(), False)
def threads():
    while True:
        worker = threading.Thread(target=lambda: None); worker.start(); worker.join()
def children():
    while True:
        os.waitpid(os.posix_spawn("/bin/true", ["true"], {}), 0)
for each in [threads] * 4 + [children] * 2:
    threading.Thread(target=each, daemon=True).start()
sys.stderr.write("ready\\n"); sys.stderr.flush()
sys.stdin.read()
"""


def _require(flag: str, why: str) -> None:
    if os.environ.get(flag) == "1":
        pytest.fail(f"{flag}=1 but this live check could not run: {why}")
    pytest.skip(why)


@linux_only
def test_live_a_holder_that_churns_threads_and_children_is_named_on_every_lookup():
    server = socket.socket(); server.bind(("127.0.0.1", 0)); server.listen(1)
    client = socket.create_connection(server.getsockname())
    accepted, _ = server.accept()
    ports = (client.getsockname()[1], server.getsockname()[1])
    holder = subprocess.Popen([sys.executable, "-c", CHURNING_HOLDER, str(client.fileno())], stdin=subprocess.PIPE,
                              stderr=subprocess.PIPE, pass_fds=[client.fileno()])
    try:
        if holder.stderr.readline().strip() != b"ready":
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", "the holder did not start")
        client.close()   # only the holder holds the connection now
        if connections._loopback_socket(*ports) is None:
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", "sock_diag could not name the connection here")
        answers = [connections.connection_owner(*ports) for _ in range(LOOKUPS)]
        missed = len([each for each in answers if each != holder.pid])
        assert missed == 0, f"{missed} of {LOOKUPS} lookups did not name the one readable holder: {set(answers)}"
    finally:
        holder.kill(); holder.communicate(timeout=30)
        accepted.close(); server.close()


UID, INODE, HOLDER, CHILD = os.getuid(), 555, 200, 201


def _fake(root, *, child_listed_again: bool, monkeypatch) -> None:
    """A /proc where HOLDER (readable, parent 1) holds the socket and lists CHILD, which can not be read. On every
    later read of HOLDER's children, CHILD is still there only when *child_listed_again*."""
    for pid in (HOLDER, CHILD):
        folder = root / str(pid)
        (folder / "task" / str(pid)).mkdir(parents=True)
        (folder / "task" / str(pid) / "children").touch()
        (folder / "status").write_text(f"Name:\tx\nUid:\t{UID}\t{UID}\t{UID}\t{UID}\n", encoding="ascii")
        (folder / "stat").write_text(f"{pid} (x) S {1 if pid == HOLDER else HOLDER} 1 1 0 -1 0\n", encoding="ascii")
    (root / str(HOLDER) / "fd").mkdir()
    os.symlink(f"socket:[{INODE}]", root / str(HOLDER) / "fd" / "3")
    listed = root / str(HOLDER) / "task" / str(HOLDER) / "children"
    listed.write_text(f"{CHILD} ", encoding="ascii")
    reads = []
    real = connections._children

    def children(pid, proc_root):
        reads.append(pid)
        if pid == HOLDER and len(reads) > 1 and not child_listed_again:
            listed.write_text("", encoding="ascii")   # the child ended and was reaped
        return real(pid, proc_root)

    monkeypatch.setattr(connections, "_children", children)
    monkeypatch.setattr(connections, "_loopback_socket", lambda client, server: (INODE, UID))


def test_an_unreadable_child_that_ended_is_not_a_reason_to_doubt(tmp_path, monkeypatch):
    _fake(tmp_path, child_listed_again=False, monkeypatch=monkeypatch)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) == HOLDER


def test_an_unreadable_child_still_listed_is_could_not_tell(tmp_path, monkeypatch):
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) is None


def _zombie(root, *, live_thread: bool) -> None:
    """CHILD (of HOLDER) has exited: its fd folder refuses, as the kernel's does for a zombie. Its leader thread is a
    zombie; with *live_thread* another of its threads runs on and holds the file table."""
    for tid, state in [(CHILD, "Z")] + ([(CHILD + 1, "S")] if live_thread else []):
        (root / str(CHILD) / "task" / str(tid)).mkdir(parents=True, exist_ok=True)
        (root / str(CHILD) / "task" / str(tid) / "stat").write_text(f"{tid} (x) {state} {HOLDER} 1 1 0\n", encoding="ascii")


def test_an_unreadable_child_that_is_a_zombie_holds_nothing(tmp_path, monkeypatch):
    """Live round 2026-12-24: most doubted children were zombies (exited, not yet reaped): no descriptor is left,
    yet ``/proc/<pid>/fd`` refuses. Every thread a zombie: the holder is named."""
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    _zombie(tmp_path, live_thread=False)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) == HOLDER


def test_a_zombie_leader_whose_other_thread_runs_stays_could_not_tell(tmp_path, monkeypatch):
    """A group leader can exit while another thread runs on with the file table, the socket included: still unreadable."""
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    _zombie(tmp_path, live_thread=True)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) is None


@pytest.mark.parametrize("same_program, named", [(True, HOLDER), (False, None)],
                         ids=["a fork of the holder, before its exec", "a child running another program"])
def test_a_child_holding_the_socket_counts_as_the_holder_only_while_it_runs_the_holders_program(
        tmp_path, monkeypatch, same_program, named):
    """Under load a browser's child sits between its fork and its exec holding the parent's socket, so every read saw
    two holders (live round 2026-12-24). A readable child running the SAME program file is the holder's own copy;
    one running another program is a second caller: could-not-tell."""
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    (tmp_path / str(CHILD) / "fd").mkdir()
    os.symlink(f"socket:[{INODE}]", tmp_path / str(CHILD) / "fd" / "3")
    (tmp_path / "browser").write_text("", encoding="ascii"); (tmp_path / "other").write_text("", encoding="ascii")
    os.symlink(tmp_path / "browser", tmp_path / str(HOLDER) / "exe")
    os.symlink(tmp_path / ("browser" if same_program else "other"), tmp_path / str(CHILD) / "exe")
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) == named
