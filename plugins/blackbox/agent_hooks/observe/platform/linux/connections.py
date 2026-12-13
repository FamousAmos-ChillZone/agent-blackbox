"""The hook sender's connection, found by the kernel (BB-058): one ``NETLINK_SOCK_DIAG`` lookup of an
exact loopback connection, then a process's own ``/proc/<pid>/fd``.

WHY: the dashboard checks that a hook event came over a connection the agent's own hook runner
holds. psutil answers that by listing every TCP socket of the machine and matching ports, about
6 ms per thousand rows; a busy server pays it on every event. Here ONE sock_diag lookup asks the
kernel for the exact connection (sender port to dashboard port, on loopback), which gives its
inode, and the runner's own /proc/<pid>/fd names it or not: constant work, whatever the machine.

Usage::

    holds_connection(pid, sender_port, 9700)   # True / False, None when it can not tell
"""

from __future__ import annotations

import os
import socket
import struct

PROC_ROOT = "/proc"

#: netlink's sock_diag family, its message type, and the request / error flags (linux/sock_diag.h,
#: linux/netlink.h).
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST = 1
NLMSG_ERROR = 2
#: inet_diag's "no cookie": find the socket by its addresses and ports alone.
INET_DIAG_NOCOOKIE = 0xFFFFFFFF
_TCP = 6
_NLMSG_HEADER = struct.Struct("=IHHII")
#: The loopback forms a hook runner's connection to the dashboard can take.
_LOOPBACK = ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"), (socket.AF_INET6, "::ffff:127.0.0.1"))
_MAX_FDS = 4096


def sock_diag_request(family: int, sender_port: int, dashboard_port: int, address: str, sequence: int = 1) -> bytes:
    """One SOCK_DIAG_BY_FAMILY request for the exact TCP socket *address*:*sender_port* to
    *address*:*dashboard_port* (an inet_diag_req_v2 with its sockid; not a dump)."""
    raw = socket.inet_pton(family, address)
    words = raw + b"\0" * (16 - len(raw))
    sockid = struct.pack("!HH", sender_port, dashboard_port) + words + words + struct.pack("=III", 0, INET_DIAG_NOCOOKIE, INET_DIAG_NOCOOKIE)
    body = struct.pack("=BBBBI", family, _TCP, 0, 0, 0xFFFFFFFF) + sockid
    return _NLMSG_HEADER.pack(_NLMSG_HEADER.size + len(body), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST, sequence, 0) + body


#: TCP_ESTABLISHED (linux/tcp_states.h): the only state a hook runner's live connection is in.
_TCP_ESTABLISHED = 1


def sock_diag_inode(reply: bytes) -> int | None:
    """The socket inode an inet_diag reply names, when it is an ESTABLISHED connection; None for an
    error reply (ENOENT: no such socket), any other state, or anything that is not a whole answer.
    WHY established only (review): with no such connection the kernel's lookup can answer with a
    socket LISTENING on that port, whose inode says nothing about the runner."""
    if len(reply) < _NLMSG_HEADER.size:
        return None
    length, kind, _flags, _sequence, _pid = _NLMSG_HEADER.unpack_from(reply)
    # inet_diag_msg: 4 bytes, the 48-byte sockid, expires, rqueue, wqueue, uid, inode.
    inode_at = _NLMSG_HEADER.size + 4 + 48 + 16
    if kind != SOCK_DIAG_BY_FAMILY or length < inode_at + 4 or len(reply) < inode_at + 4:
        return None
    if reply[_NLMSG_HEADER.size + 1] != _TCP_ESTABLISHED:
        return None
    return struct.unpack_from("=I", reply, inode_at)[0]


def _connection_inode(sender_port: int, dashboard_port: int) -> int | None:
    """The inode of the loopback connection *sender_port* -> *dashboard_port*; None when the
    kernel names none in any loopback form (or can not be asked)."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as link:   # type: ignore[attr-defined]
        link.settimeout(1.0)
        for sequence, (family, address) in enumerate(_LOOPBACK, start=1):
            link.send(sock_diag_request(family, sender_port, dashboard_port, address, sequence))
            inode = sock_diag_inode(link.recv(8192))
            if inode:
                return inode
    return None


def holds_connection(pid: int, sender_port: int, dashboard_port: int, proc_root: str = PROC_ROOT) -> bool | None:
    """Whether process *pid* holds the loopback TCP connection from *sender_port* to
    *dashboard_port*: True or False when the kernel named the connection and *pid*'s descriptors
    could be read; None when it could not tell (no such connection in any loopback form, netlink
    refused, the descriptors unreadable) — the caller then asks psutil, as before."""
    if not (0 < sender_port < 65536 and 0 < dashboard_port < 65536) or pid <= 0:
        return None
    try:
        inode = _connection_inode(sender_port, dashboard_port)
    except (OSError, AttributeError, ValueError):
        return None
    if not inode:
        return None
    wanted = f"socket:[{inode}]"
    folder = os.path.join(proc_root, str(pid), "fd")
    try:
        names = os.listdir(folder)
    except OSError:
        return None
    if len(names) > _MAX_FDS:
        return None   # too many to look through here: psutil decides (never a guessed False)
    for name in names:
        try:
            if os.readlink(os.path.join(folder, name)) == wanted:
                return True
        except OSError:
            continue
    return False

