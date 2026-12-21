"""Which programs Blackbox never runs as an administrator for an agent — ONE list every layer reads (security review
C4c / K2; LES-137): the sudo go-between (``shields.files.sandbox.brokered.admin``) and each OS's ``run_as_admin``.

A refused program runs whatever it is given next, as another user or in another root (``sudo``, ``su``, ``env``,
``doas``, ``login``, ``pkexec``, ``runuser``, ``setpriv``, ``chroot``), or is a shell builtin a ``sh -c`` line would
read as one (``command``, ``exec``, ``builtin``, ``eval``). It is found as the program itself, and behind any
pass-through program (``nice``, ``nohup``, ``timeout``, ``xargs`` …, :data:`PASS_THROUGH`), which runs the words after
it: once one is the program, every later word is looked at, options and values included, so no spelling of the
pass-through's own options hides it.

Usage::

    refused_program(["nice", "-n", "5", "sudo", "id"])   # "sudo"
    refused_program(["make", "install"])                  # ""
"""

from __future__ import annotations

import os
import re
from typing import Sequence

NOT_RUN_AS_ADMIN = frozenset({"env", "sudo", "su", "doas", "login", "pkexec", "runuser", "setpriv", "chroot",
                              "command", "exec", "builtin", "eval"})
#: Programs that run the words after them as another program.
PASS_THROUGH = frozenset({"nice", "nohup", "timeout", "gtimeout", "xargs", "stdbuf", "setsid", "caffeinate", "arch", "time",
                          "ionice", "chrt", "taskset", "flock", "unbuffer", "watch"})
#: A first word that sets a variable for the program (``DYLD_INSERT_LIBRARIES=… /usr/bin/x``).
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def refused_program(argv: Sequence[str]) -> str:
    """The refused program *argv* would run as an administrator ("NAME=value" for a leading variable setting), or ""."""
    if not argv:
        return ""
    first = os.path.basename(argv[0])
    if ASSIGNMENT.match(argv[0]):
        return argv[0].split("=", 1)[0] + "=value"
    if first in NOT_RUN_AS_ADMIN:
        return first
    if first in PASS_THROUGH:
        return next((name for word in argv[1:] if (name := os.path.basename(word)) in NOT_RUN_AS_ADMIN), "")
    return ""


__all__ = ["ASSIGNMENT", "NOT_RUN_AS_ADMIN", "PASS_THROUGH", "refused_program"]
