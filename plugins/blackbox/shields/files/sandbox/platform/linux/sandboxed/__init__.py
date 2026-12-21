"""Whether an agent's process really runs inside Blackbox's Linux sandbox (``blackbox-sandbox``), asked by the dashboard
at the agent's session start: :func:`process_is_sandboxed` (DEC-265's guard; the security review of the 1.9.1 everyday
sandbox, §H). It catches every way an agent was started around the launcher: an alias, a function, ``ZDOTDIR`` or a
PATH written into a shell startup file, whoever won the race against the restore.

SANDBOXED needs ALL the marks the launcher leaves, each of which the agent can not take back from inside:

* ``NoNewPrivs: 1`` in ``/proc/<pid>/status`` (the kernel never clears no_new_privs);
* a user AND a mount namespace other than the asker's (``/proc/<pid>/ns/user``, ``…/mnt``);
* the launcher's cgroup scope: the process's cgroup ends in ``blackbox-agents.slice/blackbox-agent-<…>.scope``
  (``helper/src/platform/linux/sandbox/scope.rs``; the cgroup tree is read-only inside the sandbox).

One missing is NOT_SANDBOXED: a bypass, or another sandbox (flatpak's bwrap sets no_new_privs and namespaces too, but
not Blackbox's scope). Whatever can not be read — the process is gone, hidepid, a field missing — is COULD_NOT_TELL,
never SANDBOXED (LES-159). The asker is the reference: the dashboard, outside every sandbox. An asker that carries the
launcher's marks itself (a hook run inside an agent's sandbox) is no reference, and the answer is COULD_NOT_TELL.

Stated: a person's own program outside the sandbox could imitate all four (its own namespaces, no_new_privs and a
``systemd-run --user`` scope of that name); this check is a tripwire for a launcher bypass, not proof against a
process built to pass it.

Usage::

    from ..sandbox_check import SandboxCheck
    if process_is_sandboxed(agent_pid) is not SandboxCheck.SANDBOXED:
        ...
"""

from __future__ import annotations

import os
import re
from typing import Optional

from ...sandbox_check import SandboxCheck

#: Where the kernel shows processes.
PROC = "/proc"
#: The slice and scope the launcher runs every agent in (``scope.rs`` ``SLICE`` / ``UNIT_PREFIX``).
AGENT_SCOPE = re.compile(r"/blackbox-agents\.slice/blackbox-agent-[0-9a-z]+-[0-9a-f]+\.scope$")
#: The most read of a status or cgroup file (both are a few hundred bytes).
MAX_READ = 16 * 1024


def _read(path: str) -> Optional[str]:
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as handle:
            return handle.read(MAX_READ)
    except OSError:
        return None


def _no_new_privs(proc: str, pid: int) -> Optional[bool]:
    status = _read(f"{proc}/{pid}/status")
    found = re.search(r"^NoNewPrivs:\s*([01])\s*$", status or "", re.MULTILINE)
    return None if found is None else found.group(1) == "1"


def _in_agent_scope(proc: str, pid: int) -> Optional[bool]:
    cgroup = _read(f"{proc}/{pid}/cgroup")
    if cgroup is None:
        return None
    unified = [line.split(":", 2)[2] for line in cgroup.splitlines() if line.startswith("0::")]
    return bool(unified) and AGENT_SCOPE.search(unified[0].strip()) is not None


def _namespace(proc: str, pid: int, kind: str) -> Optional[str]:
    try:
        return os.readlink(f"{proc}/{pid}/ns/{kind}")
    except OSError:
        return None


def _marks(proc: str, pid: int) -> Optional[tuple[bool, bool, str, str]]:
    """(no_new_privs, in an agent scope, user namespace, mount namespace), or None when any can not be read."""
    nnp, scope = _no_new_privs(proc, pid), _in_agent_scope(proc, pid)
    user, mnt = _namespace(proc, pid, "user"), _namespace(proc, pid, "mnt")
    if nnp is None or scope is None or user is None or mnt is None:
        return None
    return nnp, scope, user, mnt


def process_is_sandboxed(pid: int, reference_pid: Optional[int] = None, proc: str = PROC) -> SandboxCheck:
    """Whether *pid* runs inside Blackbox's sandbox, judged against *reference_pid* (default: this process, the
    dashboard) — see the module doc. *proc* is for tests."""
    reference_pid = os.getpid() if reference_pid is None else reference_pid
    if not all(type(each) is int and each > 0 for each in (pid, reference_pid)):
        return SandboxCheck.COULD_NOT_TELL
    agent, reference = _marks(proc, pid), _marks(proc, reference_pid)
    if agent is None or reference is None or (reference[0] and reference[1]):
        return SandboxCheck.COULD_NOT_TELL
    nnp, scope, user, mnt = agent
    if nnp and scope and user != reference[2] and mnt != reference[3]:
        return SandboxCheck.SANDBOXED
    return SandboxCheck.NOT_SANDBOXED


__all__ = ["AGENT_SCOPE", "process_is_sandboxed"]
