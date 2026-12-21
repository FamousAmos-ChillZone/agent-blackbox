"""Running one AppleScript FOR a sandboxed agent, outside the sandbox (sandbox permission
``applescript``: block, or ask each time — never allowed without asking, F5). ``osascript`` stays
refused inside (``APP_DRIVERS`` in the never-list): the script drives other apps, which act
outside the sandbox — a full escape for that run, so the person reads the whole script first.

It also runs one command as an administrator FOR an agent (sandbox permission ``admin-commands``, the agent's
``sudo``; DEC-257; the go-between ``brokered.admin`` decides whether it may): :func:`run_as_admin`, through
AppleScript's ``do shell script … with administrator privileges``, whose dialog is the system's own password
dialog. WHY it is safe to hand it an agent's words:
- the command line and the prompt reach AppleScript as ARGUMENTS (``on run argv``), never inside the script text,
  so no quote or ``&`` in them can become AppleScript;
- the command line is ``shlex.join(argv)``: ``do shell script`` hands it to ``/bin/sh``, which reads each word
  back exactly as given;
- refused before anything runs (:func:`admin_refusal`): a first word that is an option (``sudo -u``, ``-s``,
  ``-E``) or another way to become someone else (:data:`NOT_RUN_AS_ADMIN`: a second ``sudo``, ``su``, ``doas``,
  ``login``), and any character the dialog would not show as itself (a control, a new line, a direction mark, a
  zero-width or odd space: ``kernel.display_safety.show_hidden``), in the command or the prompt, and a command or
  prompt too long for the dialog to show whole. The person approves exactly what they read.
- it runs in the folder the caller names (``folder``, ``/`` when none: never the dashboard's own), entered with
  ``cd`` in the same line, and the dialog's text always ends "in <folder>", so ``chown -R root .`` or
  ``rm -rf build/`` acts where the person read it would (the 1.9.1 review, C5). The folder must be absolute, in
  its one resolved spelling (no link on the way: ``/tmp`` is ``/private/tmp``), an existing folder, and shown as
  itself.

Usage::

    run_script('tell application "Music" to pause')   # (exit code, output)
    run_as_admin(["chown", "-R", "root", "."], "Blackbox: Codex wants …", folder="/Users/me/proj")   # (exit code, output)
"""

from __future__ import annotations

import os
import shlex
import subprocess

from ......kernel.display_safety import show_hidden

OSASCRIPT = "/usr/bin/osascript"
TIMEOUT_SECONDS = 60
MAX_OUTPUT_CHARS = 64 * 1024
#: Long enough for the person to read the dialog and type their password.
ADMIN_TIMEOUT_SECONDS = 300
#: The most characters the dialog shows whole: the go-between's own limit (``brokered.admin.MAX_COMMAND_CHARS``),
#: kept here too so no caller can hand the dialog more.
MAX_ADMIN_COMMAND_CHARS = 600
MAX_ADMIN_PROMPT_CHARS = 1000
#: Programs that would run the command as yet another user, or start a shell: never run as an administrator.
NOT_RUN_AS_ADMIN = frozenset({"sudo", "su", "doas", "login"})
#: The exit code of a request refused before anything ran (as a shell says "can not execute").
NOT_RUN = 126


def run_script(script: str) -> tuple[int, str]:
    """Runs *script* (AppleScript text, read by the caller) with a clean environment; ``(exit code, output)``."""
    env = {"HOME": os.path.expanduser("~"), "USER": os.environ.get("USER", ""), "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
    try:
        done = subprocess.run([OSASCRIPT, "-l", "AppleScript", "-"], input=script, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        return 124, "the script ran too long and was stopped"
    return done.returncode, (done.stdout + done.stderr)[:MAX_OUTPUT_CHARS]


def admin_command_lines(admin: bool = True) -> list[str]:
    """``osascript`` running the command (argument 1) with the dialog's text (argument 2): append both to run it.
    *admin* False drops the administrator rights (the live test, which proves the arguments stay arguments)."""
    run = "do shell script (item 1 of argv)" + (" with prompt (item 2 of argv) with administrator privileges" if admin else "")
    return [OSASCRIPT, "-l", "AppleScript", "-e", "on run argv", "-e", run, "-e", "end run"]


def _folder_refusal(folder: object) -> str:
    """Why *folder* can not be where an administrator's command runs, or "" when it can."""
    if not isinstance(folder, str) or not folder.startswith("/"):
        return "the working folder must be an absolute folder"
    if show_hidden(folder, limit=len(folder)) != folder:
        return "the working folder holds characters the dialog would not show as themselves"
    if os.path.realpath(folder) != folder or not os.path.isdir(folder):
        return f"the working folder must be one existing folder in its own spelling ({os.path.realpath(folder)})"
    return ""


def admin_refusal(argv: object, prompt: object) -> str:
    """Why *argv* is not run as an administrator with *prompt* (see the module doc), or "" when it may be."""
    if not isinstance(argv, list) or not argv or not all(isinstance(word, str) and word for word in argv) or not isinstance(prompt, str):
        return "one command, as words, and the dialog's text"
    if argv[0].startswith("-"):
        return "sudo's own options (another user, a shell, the environment) are not run for an agent"
    if os.path.basename(argv[0]) in NOT_RUN_AS_ADMIN:
        return f"{os.path.basename(argv[0])} is not run as an administrator for an agent"
    line = shlex.join(argv)
    for text, limit in ((line, MAX_ADMIN_COMMAND_CHARS), (prompt, MAX_ADMIN_PROMPT_CHARS)):
        if show_hidden(text, limit=len(text)) != text:
            return "the command holds characters the dialog would not show as themselves"
        if len(text) > limit:
            return f"longer than {limit} characters, too long for the dialog to show whole"
    return ""


def run_as_admin(argv: list[str], prompt: str, folder: str = "/") -> tuple[int, str]:
    """Runs *argv* as an administrator, in *folder*, once the person types their password in the system's dialog
    showing *prompt* and "in <folder>"; ``(exit code, output)``. Refused requests run nothing (:data:`NOT_RUN`); a
    cancelled dialog is osascript's own error (-128)."""
    shown = f"{prompt} — in {folder}" if isinstance(prompt, str) and isinstance(folder, str) else prompt
    refusal = _folder_refusal(folder) or admin_refusal(argv, shown)
    if refusal:
        return NOT_RUN, f"blackbox: {refusal}"
    env = {"HOME": os.path.expanduser("~"), "USER": os.environ.get("USER", ""), "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
    try:
        done = subprocess.run([*admin_command_lines(), f"cd {shlex.quote(folder)} && {shlex.join(argv)}", shown], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", env=env, timeout=ADMIN_TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        return 124, "blackbox: nobody answered the password dialog; nothing ran"
    return done.returncode, (done.stdout + done.stderr)[:MAX_OUTPUT_CHARS]


__all__ = ["ADMIN_TIMEOUT_SECONDS", "MAX_ADMIN_COMMAND_CHARS", "MAX_ADMIN_PROMPT_CHARS", "NOT_RUN", "NOT_RUN_AS_ADMIN", "OSASCRIPT",
           "admin_command_lines", "admin_refusal", "run_as_admin", "run_script"]
