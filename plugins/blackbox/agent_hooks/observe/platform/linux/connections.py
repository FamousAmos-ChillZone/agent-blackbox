"""The hook sender's connection, found by the kernel (BB-058): one ``NETLINK_SOCK_DIAG`` lookup of an
exact loopback connection, then a process's own ``/proc/<pid>/fd``.

WHY: the dashboard checks that a hook event came over a connection the agent's own hook runner
holds. psutil answers that by listing every TCP socket of the machine and matching ports, about
6 ms per thousand rows; a busy server pays it on every event. Here ONE sock_diag lookup asks the
kernel for the exact connection (sender port to dashboard port, on loopback), which gives its
inode, and the runner's own /proc/<pid>/fd names it or not: constant work, whatever the machine.

Usage::

    holds_connection(pid, sender_port, 9700)   # True / False, None when it can not tell
    connection_owner(client_port, 9700)        # the one pid of this user holding it, or None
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
#: The most descriptors looked through for ONE known process (holds_connection). WHY larger (BB-065,
#: live round): a busy runner or editor past 4,096 descriptors read as could-not-tell, so the slow
#: path ran on every event; one process's list is still bounded work (one readlink each).
_MAX_FDS_ONE = 65536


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


def sock_diag_socket(reply: bytes) -> tuple[int, int] | None:
    """``(inode, uid)`` of the ESTABLISHED connection an inet_diag reply names (the uid that made the socket sits just
    before its inode); None as :func:`sock_diag_inode`."""
    inode = sock_diag_inode(reply)
    return (inode, struct.unpack_from("=I", reply, _NLMSG_HEADER.size + 4 + 48 + 12)[0]) if inode else None


def _connection_socket(sender_port: int, dashboard_port: int) -> tuple[int, int] | None:
    """``(inode, uid)`` of the loopback connection *sender_port* -> *dashboard_port*; None when the kernel names none
    in any loopback form (or can not be asked)."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as link:   # type: ignore[attr-defined]
        link.settimeout(1.0)
        for sequence, (family, address) in enumerate(_LOOPBACK, start=1):
            link.send(sock_diag_request(family, sender_port, dashboard_port, address, sequence))
            found = sock_diag_socket(link.recv(8192))
            if found:
                return found
    return None


def _loopback_socket(client_port: int, server_port: int) -> tuple[int, int] | None:
    """``(inode, uid)`` of the client end of the loopback connection *client_port* -> *server_port*, or None."""
    if not (0 < client_port < 65536 and 0 < server_port < 65536):
        return None
    try:
        return _connection_socket(client_port, server_port)
    except (OSError, AttributeError, ValueError):
        return None


def _loopback_inode(client_port: int, server_port: int) -> int | None:
    """The client end's inode of the loopback connection *client_port* -> *server_port*, or None."""
    found = _loopback_socket(client_port, server_port)
    return found[0] if found else None


def _holds_socket(fd_folder: str, wanted: str, cap: int = _MAX_FDS) -> bool | None:
    """Whether a descriptor in *fd_folder* names *wanted*; None when unreadable or past *cap*
    (never a guessed False)."""
    try:
        names = os.listdir(fd_folder)
    except OSError:
        return None
    if len(names) > cap:
        return None
    for name in names:
        try:
            if os.readlink(os.path.join(fd_folder, name)) == wanted:
                return True
        except FileNotFoundError:
            continue   # closed meanwhile: it no longer holds anything
        except OSError:
            return None   # BB-LINUX-115: a link that can not be read (EACCES) may be the socket
    return False


def holds_connection(pid: int, sender_port: int, dashboard_port: int, proc_root: str = PROC_ROOT) -> bool | None:
    """Whether process *pid* holds the loopback TCP connection from *sender_port* to
    *dashboard_port*: True or False when the kernel named the connection and *pid*'s descriptors
    could be read; None when it could not tell (no such connection in any loopback form, netlink
    refused, the descriptors unreadable) — the caller then asks psutil, as before."""
    inode = _loopback_inode(sender_port, dashboard_port) if pid > 0 else None
    return _holds_socket(os.path.join(proc_root, str(pid), "fd"), f"socket:[{inode}]", _MAX_FDS_ONE) if inode else None


#: The most of this user's processes looked through for a connection's holder.
MAX_PROCESSES = 4096


#: _real_uid's answer for a status that exists but could not be read: whose it is can not be told.
UNKNOWN_UID = -1


def _real_uid(folder: str) -> int | None:
    """The real uid ``/proc/<pid>/status`` names (readable even for an undumpable process, whose
    ``/proc/<pid>`` folder belongs to root); None when the process is gone; :data:`UNKNOWN_UID` when its
    status could not be read for another reason."""
    try:
        with open(os.path.join(folder, "status"), encoding="ascii", errors="replace") as status:
            for line in status:
                if line.startswith("Uid:"):
                    return int(line.split()[1])
    except (FileNotFoundError, ProcessLookupError):
        return None
    except (OSError, ValueError, IndexError):
        return UNKNOWN_UID
    return UNKNOWN_UID


#: The most descriptors ONE lookup reads past the scan's per-process bound, across all its processes. WHY (review
#: of b83b651e9a): an agent can park many processes with tens of thousands of descriptors; each lookup would then
#: read up to _MAX_FDS_ONE of every one with no total, stalling the dashboard for seconds.
REREAD_BUDGET = 100_000
#: :func:`_looks_through`'s answer for a readable process it did not finish reading (past both bounds).
UNREAD = "unread"


def _looks_through(folder: str, wanted: str, budget: list[int]) -> bool | str | None:
    """Whether the readable process at *folder* holds *wanted*: True / False; None when it can not be read at all (its
    descriptor folder or a link refused: undumpable, another credential); :data:`UNREAD` when it is readable but holds
    more descriptors than the scan reads and the lookup's *budget* allows (it may hold the socket too)."""
    holds = _holds_socket(os.path.join(folder, "fd"), wanted)
    if holds is not None:
        return holds
    try:
        count = len(os.listdir(os.path.join(folder, "fd")))
    except OSError:
        return None
    if count <= _MAX_FDS:
        return None   # listed but a link refused (EACCES): it can not be read
    if count > min(_MAX_FDS_ONE, budget[0]):
        budget[0] = 0
        return UNREAD
    budget[0] -= count
    return _holds_socket(os.path.join(folder, "fd"), wanted, _MAX_FDS_ONE)   # None: a link refused, it can not be read


def _holders(wanted: str, proc_root: str, uid: int) -> set[int] | None:
    """Pids of *uid*'s READABLE processes holding a descriptor naming *wanted*; None past MAX_PROCESSES or when a readable
    process could not be read through (:data:`UNREAD`). A process is *uid*'s by the real uid in its status.

    Positive placement (review: the person's paired browser was refused because gpg-agent, which git's commit
    signing starts and which makes itself undumpable, could not be read): a process whose descriptors can not be
    read is IGNORED, never named and never a reason the one readable holder is not named. Before, an unreadable
    process that could share the socket (by ancestry or cgroup) made the answer could-not-tell, and rules told the
    login's own unreadable processes apart (the ssh-agent, the person's service manager, setuid programs); each was
    an attack surface and every login carries more of them. What this leaves, stated: an unreadable process that
    holds a copy of the readable holder's connection (inherited, or taken back from an SCM_RIGHTS message) is not
    seen; an agent can reach that only outside Blackbox's sandbox, and the fix for it is pairing proven by a code
    the person types (BB-LINUX-113). With no readable holder the answer is could-not-tell: the v1 scope then answers
    UNIDENTIFIED with a HIGH finding when the owner key was used. The root helper, which could read every process,
    is not asked: it has no such query yet (DEC-393).

    The dashboard itself (this process) is never named (A1): it holds the server end of what it judges, and a
    client end it holds is its own call, never a program asking."""
    try:
        folders = [os.path.join(proc_root, name) for name in os.listdir(proc_root) if name.isdigit()]
    except OSError:
        return None
    found: set[int] = set()
    budget, looked = [REREAD_BUDGET], 0
    for folder in folders:
        if _real_uid(folder) != uid or int(os.path.basename(folder)) == os.getpid():
            continue   # gone, another user's, whose it is unreadable, or the dashboard itself
        looked += 1
        if looked > MAX_PROCESSES:
            return None
        holds = _looks_through(folder, wanted, budget)
        if holds == UNREAD:
            return None   # readable, but not read through: it may hold the socket too
        if holds:
            found.add(int(os.path.basename(folder)))
    return found


def connection_owner(client_port: int, server_port: int, proc_root: str = PROC_ROOT, uid: int | None = None) -> int | None:
    """The pid of the ONE readable process of *uid* (this user) holding the client end of the ESTABLISHED loopback
    connection *client_port* -> *server_port*. The connection's own socket comes from the kernel (sock_diag: its inode
    and the uid that made it); a socket another user made is not this user's to place. None is could-not-tell: no
    such connection, netlink refused, another user's socket, no readable holder, two (a fork), or a bound reached."""
    found = _loopback_socket(client_port, server_port)
    uid = os.getuid() if uid is None else uid   # windows-footgun: ok (Linux only)
    if found is None or found[1] != uid:
        return None
    holders = _holders(f"socket:[{found[0]}]", proc_root, uid)
    return next(iter(holders)) if holders is not None and len(holders) == 1 else None
