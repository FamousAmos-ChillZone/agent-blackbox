"""One command a sandboxed agent asked to run as an administrator, run on Linux through the system's own ``pkexec``
(polkit's password dialog), once — the platform half of the ``admin`` broker (``brokered/admin.py``; DEC-257).

The broker has parsed the command and asked the person (Blackbox's own ask, naming the agent; the system's password is
the second factor). This module decides only what runs, and runs exactly that (security review of the 1.9.1 everyday
sandbox, 2026-12-21, C1/C2/C4/C5):

* **The system's pkexec only** (:func:`system_pkexec`): the first of :data:`PKEXEC_PLACES` that is set-user-id and
  held by root with every folder above it (``root_owned.held_by_root``). Never one found by name on a PATH.
* **The program is the system's, resolved once** (:func:`program_of`): a bare name is looked up on :data:`SYSTEM_PATH`
  only, never the agent's PATH; a full path is taken as given. Either is resolved (links followed) ONCE, must sit
  directly in a system folder and be held by root, and that resolved path is what pkexec runs — a link the agent
  re-points while the dialog waits changes nothing (C1). A relative path is refused.
* **What the person approves is what runs** (:func:`refusal`, C4): no program that runs another or changes the user
  (:data:`NOT_RUN_AS_ADMIN`), no first word ``NAME=value``, and no argument — nor an option's value (``--file=./x``,
  ``-f./x``) — naming a file or folder the agent can change (not held by root): the person approves a name, and the
  agent could change what it holds before or during the run.
* **What the dialog shows is the command** (C2): polkit shortens a long line, so an argument holding a run of spaces or
  a tab, a control or a hidden character is refused.
* **Where it runs** (C5): always in ``/`` (polkit versions differ), and a relative word that names something in the
  asker's *folder* is refused, since in ``/`` it would name another file; *folder* must be one absolute existing folder
  in its own spelling.
* **Once**: polkit's ``org.freedesktop.policykit.exec`` asks every time (``auth_admin``); nothing is kept between runs;
  a cleared environment and no input.

Stated: pkexec shows polkit's own text with the command line, not the broker's prompt, and writes the command line to
the system's authentication log (:data:`ADMIN_LOG_NOTE`, for the broker's ask). A session with no polkit agent (a
server reached over ssh) can not show a dialog: pkexec answers 127 and the person is told to run it themselves.
Residual: a program that reads a folder's files by itself (``make``, ``pip install .`` in a root-held folder) reads
what is there when it runs.

Usage::

    code, output = run_as_admin(["apt", "install", "ripgrep"], "Blackbox: Claude Code wants to run this …", "/home/me/p")
"""

from __future__ import annotations

import os
import re
import stat
import subprocess

from .......kernel.display_safety import show_hidden
from ...root_owned import held_by_root

#: Where the system's pkexec is installed (Debian/Ubuntu, Fedora, Arch: /usr/bin; older: /bin).
PKEXEC_PLACES = ("/usr/bin/pkexec", "/bin/pkexec")
#: The only folders a program is looked up in and may sit in: the system's, never the agent's PATH.
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
#: Programs that run another program or change the user: never run as an administrator for an agent (C4).
NOT_RUN_AS_ADMIN = frozenset({"env", "sudo", "su", "doas", "login", "pkexec", "runuser", "setpriv", "chroot"})
#: A first word the shell reads as an assignment (``LD_PRELOAD=…``), not as the program.
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
#: Spacing polkit's dialog would shorten or a reader would miss (C2).
PADDING = re.compile(r"[ \t]{2,}|\t")
#: What the person is told before the password dialog (for the broker's ask): pkexec logs the command line.
ADMIN_LOG_NOTE = "the command and its arguments are written to the system's log"
#: How long the dialog may wait for the person (the broker's job waits on it).
ADMIN_SECONDS = 300
#: The most output kept (the tail: a command's error is at its end).
MAX_OUTPUT = 64 * 1024
#: The codes this module answers with when it ran nothing (pkexec's own: 126 refused, 127 could not ask).
REFUSED = 126
TIMED_OUT = 124
YOURSELF = "run it yourself"
CHANGEABLE = "runs a file the agent can change, so it is not run as an administrator for an agent"


def system_pkexec() -> str:
    """The system's own pkexec (see the module doc), or "" when this machine has none."""
    for place in PKEXEC_PLACES:
        try:
            facts = os.stat(place)
        except OSError:
            continue
        if stat.S_ISREG(facts.st_mode) and facts.st_mode & stat.S_ISUID and held_by_root(place):
            return place
    return ""


def _system_folders() -> set[str]:
    return {os.path.realpath(folder) for folder in SYSTEM_PATH.split(os.pathsep) if folder}


def program_of(name: str) -> str:
    """The resolved absolute path of the system program *name* names (see the module doc), or "" when it is not one."""
    if os.sep in name:
        candidates = [name] if os.path.isabs(name) else []
    else:
        candidates = [os.path.join(folder, name) for folder in SYSTEM_PATH.split(os.pathsep) if folder]
    folders = _system_folders()
    for path in candidates:
        real = os.path.realpath(path)
        if os.path.dirname(real) in folders and os.path.isfile(real) and os.access(real, os.X_OK) and held_by_root(real):
            return real
    return ""


def _folder_refusal(folder: str) -> str:
    if not os.path.isabs(folder) or show_hidden(folder, limit=len(folder)) != folder:
        return "the working folder must be an absolute folder, shown as itself"
    if os.path.realpath(folder) != folder or not os.path.isdir(folder):
        return f"the working folder must be one existing folder in its own spelling ({os.path.realpath(folder)})"
    return ""


def _values(word: str) -> list[str]:
    """The parts of *word* that may name a file: the word, what follows an ``=``, a short option's attached value."""
    values = [word]
    if "=" in word:
        values.append(word.split("=", 1)[1])
    if word.startswith("-") and not word.startswith("--") and len(word) > 2:
        values.append(word[2:])
    return [value for value in values if value]


def refusal(argv: list[str], folder: str) -> str:
    """Why *argv* is not run as an administrator for an agent asking from *folder* (see the module doc), or ""."""
    if not argv or not all(isinstance(word, str) and word for word in argv):
        return "one command, as words"
    if any(show_hidden(word, limit=len(word)) != word or "\x00" in word or PADDING.search(word) for word in argv):
        return "the command holds characters or spacing the password dialog would not show as they are"
    if ASSIGNMENT.match(argv[0]):
        return "a first word NAME=value is an assignment, not a program; it is not run as an administrator"
    if os.path.basename(argv[0]) in NOT_RUN_AS_ADMIN:
        return f"{os.path.basename(argv[0])} is not run as an administrator for an agent"
    reason = _folder_refusal(folder)
    if reason:
        return reason
    for word in argv[1:]:
        for value in _values(word):
            if value in (".", "..") or value.startswith(("./", "../")) or (
                    not os.path.isabs(value) and os.path.lexists(os.path.join(folder, value))):
                return f"{value} is relative to the agent's folder, and the command runs in /: give its full path"
            if os.path.isabs(value) and os.path.lexists(value) and not held_by_root(value):
                return f"{CHANGEABLE}: {value}"
    return ""


def _run(argv: list[str], **options: object) -> subprocess.CompletedProcess:
    return subprocess.run(argv, check=False, **options)   # type: ignore[call-overload]  # the exit code is the answer


def run_as_admin(argv: list[str], prompt: str, folder: str = "/") -> tuple[int, str]:
    """Run *argv* as an administrator through the system's pkexec, once, for an agent asking from *folder*:
    ``(exit code, output)``. *prompt* is the broker's; pkexec shows polkit's own text with the command line."""
    del prompt   # polkit shows its own message with the command line; the broker's ask names who asks
    reason = refusal(argv, folder)
    if reason:
        return REFUSED, f"Blackbox does not run this as an administrator: {reason}; {YOURSELF}."
    pkexec = system_pkexec()
    if not pkexec:
        return REFUSED, f"This machine has no system pkexec (root's, set-user-id, at {', '.join(PKEXEC_PLACES)}): nothing was run; {YOURSELF}."
    program = program_of(argv[0])
    if not program:
        return REFUSED, (f"{argv[0]} is not a program the system installed (root's, directly in {SYSTEM_PATH}): Blackbox does "
                         f"not run it as an administrator for an agent; {YOURSELF}.")
    try:
        done = _run([pkexec, program, *argv[1:]], env={"PATH": SYSTEM_PATH, "LANG": "C.UTF-8"}, cwd="/", stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=ADMIN_SECONDS)
    except subprocess.TimeoutExpired:
        return TIMED_OUT, f"The password dialog waited {ADMIN_SECONDS} seconds and nobody answered: nothing was run."
    except OSError as error:
        return REFUSED, f"pkexec could not be started ({error.strerror}); {YOURSELF}."
    output = (done.stdout or "")[-MAX_OUTPUT:]
    if done.returncode == 127 and "authentication agent" in output.lower():
        output += (f"\nThis session has no password dialog (no polkit agent, as on a server reached over ssh), so nobody "
                   f"could be asked; {YOURSELF}.")
    return done.returncode, output


__all__ = ["ADMIN_LOG_NOTE", "ADMIN_SECONDS", "MAX_OUTPUT", "NOT_RUN_AS_ADMIN", "PKEXEC_PLACES", "REFUSED", "SYSTEM_PATH",
           "TIMED_OUT", "program_of", "refusal", "run_as_admin", "system_pkexec"]
