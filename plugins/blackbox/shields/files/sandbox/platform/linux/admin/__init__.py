"""One command a sandboxed agent asked to run as an administrator, run on Linux through the system's own ``pkexec``
(polkit's password dialog), once — the platform half of the ``admin`` broker (``brokered/admin.py``; DEC-257).

The broker has already parsed the command (sudo's own options, hidden characters and an over-long line refused) and
found ``admin-commands`` set to ask. This module decides only what runs, and runs exactly that:

* **The system's pkexec only** (:func:`system_pkexec`): the first of :data:`PKEXEC_PLACES` that is set-user-id and
  held by root with every folder above it (``root_owned.held_by_root``). Never one found by name on a PATH.
* **The program is the system's** (:func:`program_of`): a bare name is looked up on :data:`SYSTEM_PATH` only, never
  on the agent's PATH, and the program found (or named by its full path) must be held by root. WHY: the person
  approves what the dialog shows; an agent that put its own ``apt`` first on its PATH, or named a file it wrote,
  would have them approve "apt update" and run its code as root. A relative path is refused for the same reason.
* **Nothing else reaches pkexec**: it is called as ``pkexec <program> <arguments…>`` (no pkexec option), with a
  cleared environment and no input; an argument holding a character the dialog would not show is refused here too.
* **Once**: polkit's ``org.freedesktop.policykit.exec`` action asks for the password every time (``auth_admin``,
  never ``auth_admin_keep``), and nothing is kept between two runs.

What polkit's dialog shows is its own text with the command line ("Authentication is needed to run `/usr/bin/apt
update' as the super user"): *prompt* (who asks) can not be shown by pkexec, so the broker's ask names the agent.
Stated: the arguments are shown as given, so ``bash ./install.sh`` runs whatever that file holds when the person
answers — they approve a command, not a file's content. A session with no polkit agent (a server reached over ssh)
can not show a dialog: pkexec answers 127 and the person is told to run the command themselves.

Usage::

    code, output = run_as_admin(["apt", "install", "ripgrep"], "Blackbox: Claude Code wants to run this …")
"""

from __future__ import annotations

import os
import stat
import subprocess

from .......kernel.display_safety import show_hidden
from ...root_owned import held_by_root

#: Where the system's pkexec is installed (Debian/Ubuntu, Fedora, Arch: /usr/bin; older: /bin).
PKEXEC_PLACES = ("/usr/bin/pkexec", "/bin/pkexec")
#: The only folders a program is looked up in: the system's, never the agent's PATH.
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
#: How long the dialog may wait for the person (the broker's job waits on it).
ADMIN_SECONDS = 300
#: The most output kept (the tail: a command's error is at its end).
MAX_OUTPUT = 64 * 1024
#: The codes this module answers with when it ran nothing (pkexec's own: 126 refused, 127 could not ask).
REFUSED = 126
TIMED_OUT = 124
YOURSELF = "run it yourself"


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


def program_of(name: str) -> str:
    """The absolute path of the system program *name* names (see the module doc), or "" when it is not one."""
    if os.sep in name:
        candidates = [name] if os.path.isabs(name) else []
    else:
        candidates = [os.path.join(folder, name) for folder in SYSTEM_PATH.split(os.pathsep)]
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK) and held_by_root(path):
            return path
    return ""


def _run(argv: list[str], **options: object) -> subprocess.CompletedProcess:
    return subprocess.run(argv, check=False, **options)   # type: ignore[call-overload]  # the exit code is the answer


def run_as_admin(argv: list[str], prompt: str) -> tuple[int, str]:
    """Run *argv* as an administrator through the system's pkexec, once: ``(exit code, output)``. *prompt* is what the
    broker would show; pkexec shows polkit's own text with the command line (module doc)."""
    del prompt   # polkit shows its own message with the command line; the broker's ask names who asks
    if not argv:
        return REFUSED, f"No command to run; {YOURSELF}."
    if any(show_hidden(word, limit=len(word)) != word or "\x00" in word for word in argv):
        return REFUSED, f"The command holds characters the password dialog would not show; Blackbox does not run it. {YOURSELF.capitalize()}."
    pkexec = system_pkexec()
    if not pkexec:
        return REFUSED, f"This machine has no system pkexec (root's, set-user-id, at {', '.join(PKEXEC_PLACES)}): nothing was run; {YOURSELF}."
    program = program_of(argv[0])
    if not program:
        return REFUSED, (f"{argv[0]} is not a program the system installed (root's, in {SYSTEM_PATH}): Blackbox does not run "
                         f"it as an administrator for an agent; {YOURSELF}.")
    try:
        done = _run([pkexec, program, *argv[1:]], env={"PATH": SYSTEM_PATH, "LANG": "C.UTF-8"}, stdin=subprocess.DEVNULL,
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


__all__ = ["ADMIN_SECONDS", "MAX_OUTPUT", "PKEXEC_PLACES", "REFUSED", "SYSTEM_PATH", "TIMED_OUT", "program_of",
           "run_as_admin", "system_pkexec"]
