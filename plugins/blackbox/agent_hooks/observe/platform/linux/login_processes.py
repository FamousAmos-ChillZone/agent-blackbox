"""The ssh-agent a person's desktop login started for itself, told apart from an agent's look-alike by what
only root and the kernel write (BB-LINUX-PENDING-51acca, live round 2026-12-24, Xfce on Ubuntu 24.04).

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


__all__ = ["RECORD_OWNER", "SESSIONS_ROOT", "SSH_AGENT_NAME", "STARTUP_SECONDS", "sessions_own_ssh_agent"]
