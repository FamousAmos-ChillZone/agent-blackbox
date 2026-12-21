"""``admin``: one command a sandboxed agent wants to run as an administrator (its ``sudo``; sandbox permission
``admin-commands``; DEC-257).

The system's own password dialog is the question: it shows the WHOLE command, and only the person's password lets it
run — Blackbox never answers it, so the permission is asked or blocked, never allowed for good. Each request is its
own dialog and its own run: no password, grant or sudo timestamp is kept between two (each run is a new process).

* Only ``sudo <command>`` is served: sudo's own options (``-u`` another user, ``-s``/``-i`` a shell, ``-E`` the
  environment …) are refused, as are control or hidden characters (they would hide part of the command in the
  dialog) and a command too long to show whole (:data:`MAX_COMMAND_CHARS`).
* The hooks have judged the agent's command line before it reached the sandbox (``root-writes``, the never-list):
  this go-between adds the person's own yes, never a way round those.
* The run is a job (the dialog waits for the person); the audit row names the program and the exit code, never the
  command line (an argument may be a token).
* Running a command as an administrator is the platform's (``platform.run_as_admin(argv, prompt, folder) -> (code, output)``, in the asker's folder, which the dialog names,
  macOS: AppleScript ``do shell script … with administrator privileges``; Linux: ``pkexec``). A machine whose
  platform has none yet answers 501, saying so (LES-160).

**Security cost:** the command runs as root, outside the sandbox, for the whole machine.

Usage::

    API_WRITES["admin"](context, {"argv": ["launchctl", "kickstart", "-k", "system/com.example"], "cwd": "/…"})
"""

from __future__ import annotations

import os
import shlex
from typing import Any, Callable, Mapping, Optional

from ..... import audit
from .....kernel.agent_hosts import product_name
from .....kernel.display_safety import show_hidden
from ....shield_api import ShieldApiError, ShieldContext
from .. import permissions, platform
from ..permissions import Mode
from .asking import Asking, Planned

PERMISSION = "admin-commands"
MAX_ARGS = 64
#: The most characters the command may take in the dialog, so it is always shown whole.
MAX_COMMAND_CHARS = 600
NOT_HERE = "Running a command as an administrator for an agent is not supported on this machine yet; run it yourself."
#: The platform's runner (None while this machine's platform has none).
run_as_admin: Optional[Callable[[list[str], str, str], tuple[int, str]]] = getattr(platform, "run_as_admin", None)


def parse(argv: Any) -> str:
    """The command line *argv* (sudo's arguments) runs, as the person reads it; raises ShieldApiError(400) otherwise."""
    if not isinstance(argv, list) or not argv or len(argv) > MAX_ARGS or not all(isinstance(word, str) and word for word in argv):
        raise ShieldApiError(400, "Blackbox runs one command as an administrator: sudo <command>")
    if argv[0].startswith("-"):
        raise ShieldApiError(400, "Blackbox runs sudo <command> only, without sudo's own options (another user, a shell, "
                                  "the environment)")
    line = shlex.join(argv)
    if any(ord(char) < 32 or ord(char) == 127 for char in line) or show_hidden(line, limit=len(line)) != line:
        raise ShieldApiError(400, "the command holds characters the dialog would not show; Blackbox does not run it")
    if len(line) > MAX_COMMAND_CHARS:
        raise ShieldApiError(400, f"the command is longer than {MAX_COMMAND_CHARS} characters, too long to show you whole")
    return line


def prompt(who: str, line: str, folder: str = "") -> str:
    """What the system's password dialog says: who asks, the whole command, and the folder it runs in."""
    where = f" in {folder}" if folder else ""
    return f"Blackbox: {who} wants to run this as an administrator, once{where}: {line} — type your password only if you want it."


def run(context: ShieldContext, body: Mapping[str, Any]) -> Planned:
    """The ``admin`` endpoint's door (see the module doc): raises when refused, else the planned run."""
    line = parse(body.get("argv"))
    asked = Asking.of(context, body)
    settings, permission = permissions.current(), permissions.BY_ID[PERMISSION]
    mode = settings.mode(permission, asked.agent, asked.folder) if asked.agent else settings.strictest_mode(permission, asked.folder)
    if mode is not Mode.ASK or not permission.controllable:
        raise ShieldApiError(403, f"{permission.name} is blocked for this AI agent in Blackbox's sandbox permissions; "
                                  "run it yourself.")
    runner = run_as_admin
    if runner is None:
        raise ShieldApiError(501, NOT_HERE)
    argv = list(body["argv"])
    # The asker's folder (security review J10 / C5): the platform runs the command there, never at "/" by default, and
    # the dialog names it, so a relative path means what the person reads.
    text = prompt(product_name(asked.agent) if asked.agent else "An AI agent", line, asked.folder)

    def work() -> tuple[int, str]:
        code, output = runner(argv, text, asked.folder)
        audit.record_for(audit.SANDBOX_RECORDER, event="brokered_admin", workspace=asked.folder,
                         detail={"program": os.path.basename(argv[0]), "agent": asked.agent, "exit": code})
        return code, output
    return Planned("admin", f"sudo {line}", asked, work)


__all__ = ["MAX_COMMAND_CHARS", "NOT_HERE", "PERMISSION", "parse", "prompt", "run"]
