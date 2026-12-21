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
import re
import shlex
import threading
import time
from typing import Any, Callable, Mapping, Optional

from ..... import audit
from .....kernel.agent_hosts import product_name
from .....kernel.display_safety import show_hidden
from ....shield_api import ShieldApiError, ShieldContext
from .. import permissions, platform
from ..permissions import Mode
from .asking import Asking, Planned, decide

PERMISSION = "admin-commands"
MAX_ARGS = 64
#: The most characters the command may take in the dialog, so it is always shown whole.
MAX_COMMAND_CHARS = 600
NOT_HERE = "Running a command as an administrator for an agent is not supported on this machine yet; run it yourself."
#: The platform's runner (None while this machine's platform has none).
run_as_admin: Optional[Callable[[list[str], str, str], tuple[int, str]]] = getattr(platform, "run_as_admin", None)
#: ``(exit code, output) -> bool``: whether the person cancelled the system's dialog (each OS's own signal: osascript's
#: -128, pkexec's dismissed dialog); an OS without one never says so.
dialog_cancelled: Callable[[int, str], bool] = getattr(platform, "admin_dialog_cancelled", lambda code, output: False)
#: What the person is told about where the command line is written (Linux: pkexec logs it, security review C7).
LOG_NOTE: str = getattr(platform, "ADMIN_LOG_NOTE", "")
#: Programs never run as an administrator for an agent (security review C4c): each would run whatever it is given next,
#: as another user, or in another root.
NOT_RUN_AS_ADMIN = frozenset({"env", "sudo", "su", "doas", "login", "pkexec", "runuser", "setpriv", "chroot"})
#: A first word that sets a variable for the program (C4b: ``DYLD_INSERT_LIBRARIES=… /usr/bin/x``).
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
#: What Blackbox can not check in a command it runs (said in its question, C4: refuse rather than pin).
RESIDUAL = ("a program that reads files in that folder (make, pip install ., a build script) runs what they say, as an "
            "administrator")
#: How long the asking stops for an agent session after the person cancelled the system's dialog (C3).
COOL_SECONDS = 60 * 60
_lock = threading.Lock()
_running: set[str] = set()
_cooled: dict[str, float] = {}


def parse(argv: Any) -> str:
    """The command line *argv* (sudo's arguments) runs, as the person reads it; raises ShieldApiError(400) otherwise."""
    if not isinstance(argv, list) or not argv or len(argv) > MAX_ARGS or not all(isinstance(word, str) and word for word in argv):
        raise ShieldApiError(400, "Blackbox runs one command as an administrator: sudo <command>")
    if argv[0].startswith("-"):
        raise ShieldApiError(400, "Blackbox runs sudo <command> only, without sudo's own options (another user, a shell, "
                                  "the environment)")
    if _ASSIGNMENT.match(argv[0]) or os.path.basename(argv[0]) in NOT_RUN_AS_ADMIN:
        raise ShieldApiError(400, "Blackbox does not run a variable setting, env, sudo, su, doas, login or the like as an "
                                  "administrator for an agent: each runs whatever comes next")
    if any("  " in word for word in argv):
        raise ShieldApiError(400, "an argument holds a run of spaces the dialog may shorten; Blackbox does not run it")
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


def question(line: str, folder: str) -> str:
    """What Blackbox's own question shows the person before any dialog (C2): the whole command, where it runs, what
    Blackbox can not check in it, and where the system writes it."""
    note = f" Note: {LOG_NOTE}." if LOG_NOTE else ""
    return f"sudo {line} — in {folder or '/'}. Blackbox can not check what {RESIDUAL}.{note}"


def run(context: ShieldContext, body: Mapping[str, Any]) -> Planned:
    """The ``admin`` endpoint's door (see the module doc): raises when refused, else the planned run.

    Blackbox asks first (security review C2: its own question names the agent and shows the whole command, the folder
    and what it can not check; the system's password dialog is the second factor); each allow is for one run. One
    administrator command runs at a time per agent session (C3: 409 meanwhile), and after the person cancels the
    system's dialog that session is not asked again for :data:`COOL_SECONDS` (403)."""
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
    session = asked.instance or asked.agent or f"pid:{asked.pid}"
    _admitted(session)
    decide(PERMISSION, asked, question(line, asked.folder), show_whole=True)
    argv = list(body["argv"])
    # The asker's folder (security review J10 / C5): the platform runs the command there, never at "/" by default, and
    # the dialog names it, so a relative path means what the person reads.
    text = prompt(product_name(asked.agent) if asked.agent else "An AI agent", line, asked.folder)
    with _lock:
        _running.add(session)

    def work() -> tuple[int, str]:
        try:
            code, output = runner(argv, text, asked.folder)
        finally:
            with _lock:
                _running.discard(session)
        if dialog_cancelled(code, output):
            with _lock:
                _cooled[session] = time.time()
        audit.record_for(audit.SANDBOX_RECORDER, event="brokered_admin", workspace=asked.folder,
                         detail={"program": os.path.basename(argv[0]), "agent": asked.agent, "exit": code})
        return code, output
    # The job keeps the program's name only (C7: the command line may hold a token; the dialog showed it whole).
    return Planned("admin", f"sudo {os.path.basename(argv[0])}", asked, work)


def _admitted(session: str) -> None:
    """Raises unless *session* may be asked now: not while one of its commands runs (409), not while it is cooled after
    a cancelled dialog (403)."""
    with _lock:
        if session in _running:
            raise ShieldApiError(409, "Blackbox runs one administrator command at a time for an agent; wait for the "
                                      "one running to end.")
        if time.time() - _cooled.get(session, 0.0) < COOL_SECONDS:
            raise ShieldApiError(403, "You cancelled the last administrator command for this agent; Blackbox does not ask "
                                      "again in this session. Run it yourself if you meant to.")


def reset() -> None:
    """Tests: forget the running commands and the cooled sessions."""
    with _lock:
        _running.clear()
        _cooled.clear()


__all__ = ["COOL_SECONDS", "MAX_COMMAND_CHARS", "NOT_HERE", "NOT_RUN_AS_ADMIN", "PERMISSION", "RESIDUAL", "parse", "prompt",
           "question", "reset", "run"]
