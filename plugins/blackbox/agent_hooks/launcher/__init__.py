"""The hook launcher (``agent-hooks/python``): the small shell script every coding agent's hook names instead of a Python.

WHY: hooks named ``sys.executable`` — Hermes's VERSIONED environment, which an update can prune, leaving every hook on a
missing Python (E2E 2026-11-21). The launcher runs the runner with a Python that exists, and lets the agent go on
(fail-open) when none does.

Usage::

    launcher.write()              # the script, written where it differs; its path
    launcher.python_now()         # the first Python it would run now, "" = none
    launcher.believed_pythons()   # the base interpreters the sender check believes
"""

from __future__ import annotations

import glob
import os
import shlex
import sys
from pathlib import Path

from ...kernel import constants, engine_link
from ...kernel.agent_hosts import runner_record
from ...kernel.bounded_files import atomic_write, narrow_mode
from .. import judge_python
from ..protect import hook_watch

NAME = "python"


def write() -> Path:
    """Write the launcher in Blackbox's data folder; its path.

    The runner's local judgement reads config through the plugin's YAML library, so the launcher tries first the
    interpreters of the Pythons proven to import it (:func:`pythons`), always ``-I -S`` (no environment variable, ``.pth``
    or ``pyvenv.cfg`` runs code in it), then the newest Hermes environment, and lets the agent go on (exit 0) when none
    is — leaving the time in ``hook_watch.no_python_mark()``, a HIGH finding (FIX-0561)."""
    target = constants.blackbox_home() / "agent-hooks" / NAME
    hermes_envs = shlex.quote(str(constants.hermes_root())) + "/installs/*/environments/*/venv/bin/python3"
    first = " ".join(shlex.quote(python) for python in pythons())
    text = (
        "#!/bin/sh\n"
        "# Blackbox: the Python that runs coding agents' hooks. Rewritten by Blackbox; safe to delete.\n"
        f"for py in {first} $(ls -t {hermes_envs} 2>/dev/null); do\n"
        '    [ -x "$py" ] && exec "$py" -I -S "$@"\n'
        "done\n"
        f"date -u +%Y-%m-%dT%H:%M:%SZ > {shlex.quote(str(hook_watch.no_python_mark()))} 2>/dev/null\n"
        "exit 0   # no Python left: the agent goes on (fail-open), and the next hook watch says so\n"
    )
    if not target.exists() or target.read_text(encoding="utf-8-sig") != text:
        atomic_write(target, text, mode=runner_record.LAUNCHER_MODE)   # by rename: a shell running the old one reads it to its end
    narrow_mode(target, runner_record.LAUNCHER_MODE)
    return target


def pythons() -> list[str]:
    """The launcher's first interpreters: the base ones the sender check believes (:func:`believed_pythons`),
    then the stable links as given (LES-179: an engine update keeps the hooks running, unproven, until a rewrite)."""
    stable = [engine_link.stable(python) for python in judge_python.judgement_pythons() or [sys.executable]]
    return list(dict.fromkeys([*believed_pythons(), *stable]))


def believed_pythons() -> list[str]:
    """The base interpreters the hook sender check believes (FIX-0935 review)."""
    return judge_python.resolved(judge_python.judgement_pythons() or [sys.executable])


def python_now() -> str:
    """The first Python the hook launcher would run now ("" = none): checking has resumed."""
    envs = sorted(glob.glob(str(constants.hermes_root() / "installs/*/environments/*/venv/bin/python3")))
    return next((python for python in [*pythons(), *envs] if os.access(python, os.X_OK)), "")


__all__ = ["NAME", "believed_pythons", "python_now", "pythons", "write"]
