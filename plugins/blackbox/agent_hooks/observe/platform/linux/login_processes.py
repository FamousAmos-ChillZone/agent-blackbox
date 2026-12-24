"""The processes of the person's whose descriptors this user can not read and that still can not be the asker
of a connection: the dashboard itself and the person's sshd session (:func:`never_the_asker`), the ssh-agent a
desktop login started for itself (:func:`sessions_own_ssh_agent`) and the person's service manager
(:func:`users_own_manager`), and a setuid-root program (:func:`runs_with_roots_privilege`) — told apart from an agent's look-alike by what only root and the kernel write.

The ssh-agent (BB-LINUX-PENDING-51acca, live round 2026-12-24, Xfce on Ubuntu 24.04):

WHY: on an X11 desktop that does not give each program its own scope (Xfce, MATE, LXDE, Cinnamon), the
login starts ``ssh-agent`` inside its own ``session-<id>.scope`` (Xfce's session manager runs
``ssh-agent -s`` itself; Debian's ``/etc/X11/Xsession.d/90x11-common_ssh-agent`` does it for others), and
every program the person opens runs in that scope too. ssh-agent makes
itself undumpable, so its descriptors can not be read, and :func:`connections._could_share` counts a
process in the browser's own cgroup as one that could hold the browser's connection. Every pairing then
answered "could not tell which program asked".

Being undumpable proves nothing: any program can make itself so. A process is taken for the session's
own ssh-agent here only when ALL of these hold, and every one is written by root or the kernel:

* it and the connection's holder are in the same LOGIN SESSION scope, ``session-<id>.scope``, which
  logind made and root owns (a process of the person can not move itself into it);
* logind's own record of that session (``/run/systemd/sessions/<id>``, root's) names the person's uid,
  that scope, and its leader L, the process that opened the login;
* the session's first program R (the person's process whose parent is L) started within
  :data:`STARTUP_SECONDS` of L, and the process started after R and within :data:`STARTUP_SECONDS` of it;
* the process is named ``SSH_AGENT_PID`` in the environment of R (fixed when R last ran a program: the
  Xsession script sets it before it starts the desktop) or of a program R started after the process
  (Xfce's session manager learns the pid and hands it to the panel and the rest of the desktop). An
  environment is fixed when its program starts, and no program of the person's can change another's;
  a name older than the process it names (a program that killed the real agent and took its pid) and a
  process started later than the login's first minute do not pass;
* it is neither the holder's ancestor nor its descendant.

The program name ``ssh-agent`` is checked too, but it is not what this rests on: anyone can set a
process's name. What this rests on is that, apart from its first minute, everything in a session scope
descends from a program the person started. An agent that runs in the person's login in that first
minute (a login item planted earlier) already controls the whole session. Blackbox watches those
places (persistence), and such an agent could load code into the browser itself.

The service manager (GNOME on Ubuntu 24.04, the same live round): systemd 255 starts each person's
``systemd --user`` holding CAP_WAKE_ALARM, a capability the person's other programs lack, so the kernel
refuses this user its descriptors; and on GNOME every program the person opens descends from it (the
terminal server, the shell's launcher). Every pairing on GNOME answered "could not tell". It is taken for
the person's own manager only when:

* it is in ``user@<uid>.service``'s ``init.scope``, its parent is pid 1 and its name ``systemd``;
* it holds capabilities this program does not: only root (pid 1 starting it) or a root-installed file's
  capabilities give a person's process those, and a program of root's is not an agent's code (an exec'd
  file with capabilities ignores LD_PRELOAD and refuses ptrace);
* it started within :data:`MANAGER_SECONDS` of logind's root-owned record of the person's first login
  (``/run/systemd/users/<uid>``, ``REALTIME``): systemd starts the manager at that moment, and no program
  can start in the past.
"""

from __future__ import annotations

import os
import re

#: Where logind keeps one root-owned file per login session (``LEADER=``, ``UID=``, ``SCOPE=``).
SESSIONS_ROOT = "/run/systemd/sessions"
#: Who must own a session's record (root: logind). A test that builds a fake record names its own uid.
RECORD_OWNER = 0
#: How long after the login a session's own startup may still start its ssh-agent. A desktop login
#: runs its Xsession scripts in well under a second; this leaves room for a slow, loaded VM.
STARTUP_SECONDS = 60
#: The program name the Xsession script's agent runs under (not a boundary: see the module doc).
SSH_AGENT_NAME = "ssh-agent"
#: Where logind keeps one root-owned file per person (``REALTIME=``: when their first login began, in µs).
USERS_ROOT = "/run/systemd/users"
#: How far the service manager's start may be from logind's record of the person (systemd starts it then).
MANAGER_SECONDS = 10
MANAGER_NAME = "systemd"
_MANAGER_SCOPE = "/user.slice/user-{uid}.slice/user@{uid}.service/init.scope"
_SESSION_SCOPE = re.compile(r"^/user\.slice/user-(\d+)\.slice/session-([A-Za-z0-9_-]+)\.scope$")
#: ``stat``'s fields after ``(comm)``: index 0 is field 3, so field N is index N - 3.
_PPID_INDEX, _STARTTIME_INDEX = 4 - 3, 22 - 3
#: The most bytes of one environment read (the Xsession's is a few KiB).
_MAX_ENVIRON = 256 * 1024


def _stat(pid: int, proc_root: str) -> tuple[str, int, int] | None:
    """(program name, parent, start tick) from *pid*'s ``stat``, readable for an undumpable process too."""
    try:
        with open(os.path.join(proc_root, str(pid), "stat"), encoding="ascii", errors="replace") as stat:
            text = stat.read()
        head, _, rest = text.rpartition(")")
        fields = rest.split()
        return head.partition("(")[2], int(fields[_PPID_INDEX]), int(fields[_STARTTIME_INDEX])
    except (OSError, ValueError, IndexError):
        return None


def _session(scope_id: str, uid: int, scope: str) -> int | None:
    """The leader logind's root-owned record of session *scope_id* names, when it is *uid*'s and in *scope*."""
    path = os.path.join(SESSIONS_ROOT, scope_id)
    try:
        if os.stat(path).st_uid != RECORD_OWNER:
            return None
        with open(path, encoding="utf-8-sig", errors="replace") as record:
            fields = dict(line.split("=", 1) for line in record.read(65536).splitlines() if "=" in line)
        if fields.get("UID") != str(uid) or fields.get("SCOPE") != os.path.basename(scope):
            return None
        return int(fields["LEADER"])
    except (OSError, ValueError, KeyError):
        return None


def _names_agent(pid: int, agent: int, proc_root: str) -> bool:
    """Whether *pid*'s environment sets ``SSH_AGENT_PID`` to exactly *agent*."""
    try:
        with open(os.path.join(proc_root, str(pid), "environ"), "rb") as environ:   # windows-footgun: ok (binary)
            words = environ.read(_MAX_ENVIRON).split(b"\0")
    except OSError:
        return False
    return f"SSH_AGENT_PID={agent}".encode() in words


def _members(scope: str, cgroup_root: str) -> list[int]:
    try:
        with open(os.path.join(cgroup_root, scope.lstrip("/"), "cgroup.procs"), encoding="ascii") as members:
            return [int(pid) for pid in members.read().split()]
    except (OSError, ValueError):
        return []


def sessions_own_ssh_agent(hidden: int, holder: int, uid: int, proc_root: str, cgroup_root: str) -> bool:
    """Whether unreadable process *hidden* is the ssh-agent the login session of *holder* (the one
    readable holder of the asker's connection) started for itself, by the rules in the module doc.
    Anything that can not be read answers False: *hidden* then still makes the answer could-not-tell."""
    from .connections import _cgroup, _parents, _real_uid   # lazy: connections imports this module
    scope = _cgroup(hidden, proc_root)
    found = _SESSION_SCOPE.match(scope)
    if not found or int(found.group(1)) != uid or _cgroup(holder, proc_root) != scope:
        return False
    hidden_stat, leader = _stat(hidden, proc_root), _session(found.group(2), uid, scope)
    if hidden_stat is None or hidden_stat[0] != SSH_AGENT_NAME or leader is None or leader <= 1:
        return False
    above_holder, above_hidden = _parents(holder, proc_root), _parents(hidden, proc_root)
    if above_holder is None or above_hidden is None or hidden in above_holder or holder in above_hidden:
        return False
    leader_stat = _stat(leader, proc_root)
    if leader_stat is None or _cgroup(leader, proc_root) != scope:
        return False
    persons = [pid for pid in _members(scope, cgroup_root) if pid != hidden and _real_uid(os.path.join(proc_root, str(pid))) == uid]
    started = {pid: seen for pid in persons if (seen := _stat(pid, proc_root)) is not None}
    # The first program: the leader itself when a display manager opens the login as the person.
    firsts = [leader] if leader in started else [pid for pid, (_, parent, _) in started.items() if parent == leader]
    window = STARTUP_SECONDS * os.sysconf("SC_CLK_TCK")
    agent_started = hidden_stat[2]
    for first in firsts:
        first_started = started[first][2]
        if not (leader_stat[2] <= first_started <= leader_stat[2] + window and first_started <= agent_started <= first_started + window):
            continue
        namers = [first] + [pid for pid, (_, parent, tick) in started.items() if parent == first and tick >= agent_started]
        if any(_names_agent(namer, hidden, proc_root) for namer in namers):
            return True
    return False


#: The title root's sshd gives its privileged monitor, the parent of the person's sshd session process
#: ("sshd: admin [priv]"; OpenSSH 9.8+ "sshd-session: admin [priv]").
_SSHD_TITLES = (b"sshd:", b"sshd-session:", b"/usr/sbin/sshd")


def never_the_asker(pid: int, proc_root: str) -> bool:
    """Whether unreadable process *pid* is one that can not hold the asker's connection, whatever its
    relation to it (live round, bb-r37-u24c: pairing failed on every Linux machine).

    * The dashboard itself (this process): it holds the server end, never the asker's.
    * The person's sshd session process ("sshd: admin@notty"), undumpable because it changed user from
      root: its parent is root's sshd (a root process's title the person can not set, never pid 1), and
      an undumpable process still runs its parent's code (an exec would have made it readable again).
      sshd never hands a connection to the dashboard down to the shell it starts; one it forwards
      itself it holds itself, and that reads as no readable holder (could not tell).
    An agent's undumpable process orphaned to init, run from the person's crontab or under a parent
    that only names itself sshd has none of this, and still makes the answer could-not-tell."""
    from .connections import _parents, _real_uid   # lazy: connections imports this module
    if pid == os.getpid():
        return True
    above = _parents(pid, proc_root)
    if not above or above[0] <= 1 or _real_uid(os.path.join(proc_root, str(above[0]))) != 0:
        return False
    try:
        with open(os.path.join(proc_root, str(above[0]), "cmdline"), "rb") as command:   # windows-footgun: ok (binary)
            return command.read(64).startswith(_SSHD_TITLES)
    except OSError:
        return False


def _capabilities(status_path: str) -> int | None:
    """The permitted capabilities (``CapPrm``) a ``status`` file names; None unreadable."""
    try:
        with open(status_path, encoding="ascii", errors="replace") as status:
            return next((int(line.split()[1], 16) for line in status if line.startswith("CapPrm:")), None)
    except (OSError, ValueError, IndexError):
        return None


def _login_began(uid: int) -> float | None:
    """When the person's first login began (seconds since the epoch), from logind's root-owned record."""
    path = os.path.join(USERS_ROOT, str(uid))
    try:
        if os.stat(path).st_uid != RECORD_OWNER:
            return None
        with open(path, encoding="utf-8-sig", errors="replace") as record:
            fields = dict(line.split("=", 1) for line in record.read(65536).splitlines() if "=" in line)
        return int(fields["REALTIME"]) / 1_000_000
    except (OSError, ValueError, KeyError):
        return None


def _boot_time(proc_root: str) -> float | None:
    try:
        with open(os.path.join(proc_root, "stat"), encoding="ascii", errors="replace") as stat:
            return next((float(line.split()[1]) for line in stat if line.startswith("btime ")), None)
    except (OSError, ValueError, IndexError):
        return None


def users_own_manager(hidden: int, uid: int, proc_root: str) -> bool:
    """Whether unreadable process *hidden* is the person's own service manager (``systemd --user``), by the
    rules in the module doc. Anything that can not be read answers False (still could-not-tell)."""
    from .connections import _cgroup   # lazy: connections imports this module
    if _cgroup(hidden, proc_root) != _MANAGER_SCOPE.format(uid=uid):
        return False
    found = _stat(hidden, proc_root)
    if found is None or found[0] != MANAGER_NAME or found[1] != 1:
        return False
    theirs, ours = _capabilities(os.path.join(proc_root, str(hidden), "status")), _capabilities(os.path.join(proc_root, "self", "status"))
    if not theirs or ours is None or theirs & ~ours == 0:
        return False
    began, boot = _login_began(uid), _boot_time(proc_root)
    if began is None or boot is None:
        return False
    return abs(boot + found[2] / os.sysconf("SC_CLK_TCK") - began) <= MANAGER_SECONDS


def runs_with_roots_privilege(hidden: int, uid: int, proc_root: str) -> bool:
    """Whether *hidden*, a process of the person's (real uid *uid*), runs with root's EFFECTIVE uid: a setuid-root
    program (``fusermount3``, ``pkexec`` asking). WHY it is not an agent's (A2, the same reasoning as the
    capability rule): only a root-owned file with the setuid bit gives a person's process root's effective uid,
    the kernel runs it under secure-exec (LD_PRELOAD and its kin ignored) and refuses the person ptrace, so its
    code is root's file's. A program that drops back to the person is dumpable again once it runs another
    program, and is read like any other; one setuid to another ordinary user proves nothing and still counts."""
    try:
        with open(os.path.join(proc_root, str(hidden), "status"), encoding="ascii", errors="replace") as status:
            ids = next((line.split()[1:3] for line in status if line.startswith("Uid:")), [])
        return len(ids) == 2 and int(ids[0]) == uid and int(ids[1]) == 0
    except (OSError, ValueError):
        return False


def never_an_agents(hidden: int, holder: int, uid: int, proc_root: str, cgroup_root: str) -> bool:
    """Whether unreadable process *hidden* can not be an agent's, though it could share *holder*'s socket: a
    setuid-root program, the person's service manager or the login's ssh-agent (module doc)."""
    return (runs_with_roots_privilege(hidden, uid, proc_root) or users_own_manager(hidden, uid, proc_root)
            or sessions_own_ssh_agent(hidden, holder, uid, proc_root, cgroup_root))


__all__ = ["MANAGER_SECONDS", "RECORD_OWNER", "SESSIONS_ROOT", "SSH_AGENT_NAME", "STARTUP_SECONDS", "USERS_ROOT",
           "never_an_agents", "never_the_asker", "runs_with_roots_privilege", "sessions_own_ssh_agent", "users_own_manager"]
