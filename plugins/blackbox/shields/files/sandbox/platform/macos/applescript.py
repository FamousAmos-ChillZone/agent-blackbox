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
- it runs in the folder the caller names (``folder``, ``/`` when none: never the dashboard's own), and the
  dialog's text always ends "in <folder>", so ``chown -R root .`` or ``rm -rf build/`` acts where the person read
  it would (the 1.9.1 review, C5). The folder must be absolute, in its one resolved spelling (no link on the way:
  ``/tmp`` is ``/private/tmp``), an existing folder, and shown as itself. WHY it is checked again in the line
  (``cd -- F && [ "$(pwd -P)" = F ] && …``): the shell enters it only after the password, and during the dialog
  the agent could replace a folder it owns with a link; once entered, a later swap can not move the shell. With
  no folder named, a relative word (``.``, ``..``, ``./x``) is refused: it would mean the root folder.
- what the person approves is what runs (the review, C4): a word that is an existing file the agent could change
  (the program given by path, a script, ``make -f``'s file, ``installer -pkg``'s package; relative words are read
  in the folder) is refused, since the agent could change it before or while it runs as root. A file is held by
  root when it, its folder and every folder above it belong to root and no one else may write them, by its own
  path and by the one it resolves to (a link in the agent's folder can be re-pointed). WHY refuse, not pin by
  hash: a hash taken at the ask can not close the window before root opens the file, and a root-owned copy needs
  root before the dialog. The same rule reads a value attached to an option (``--file=./x``, ``-f./x``), a folder
  an installer is given, and a bundle folder (``.pkg``, ``.mpkg``, ``.app``): what is inside could be changed too.
  Held by root also means no ACL entry lets anyone else write (:func:`_acl_allows`). A path-like word that does not
  exist yet is judged by the first folder above it that does: where the agent can write, it is refused, since the
  agent could create it after the person's yes (``bash ./later.sh``). A first word ``NAME=value``
  (a shell assignment, a library to preload) and ``env`` are refused too. Residual: a command that reads files from its folder by itself (``make``, ``pip install .``)
  still reads the agent's files as root; the dialog names the folder.

Usage::

    run_script('tell application "Music" to pause')   # (exit code, output)
    run_as_admin(["chown", "-R", "root", "."], "Blackbox: Codex wants …", folder="/Users/me/proj")   # (exit code, output)
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Optional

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
#: Programs that would run the command as yet another user, start a shell, or run what they are given with a changed
#: environment: never run as an administrator.
NOT_RUN_AS_ADMIN = frozenset({"sudo", "su", "doas", "login", "env"})
#: A first word the shell reads as an assignment (``DYLD_INSERT_LIBRARIES=…``), not as the program.
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
#: Folders that are one installable thing: whatever is inside them runs or is installed as a whole.
BUNDLE_SUFFIXES = (".pkg", ".mpkg", ".app")
#: A folder holding one of these runs as code (``python ./folder``).
RUNNABLE_FOLDER_FILES = ("__main__.py", "__main__.pyc")
#: Python's options that put the working folder first on the import path (``-m module``, ``-c code``).
PYTHON_FOLDER_IMPORTS = frozenset("mc")
#: What the refusal of Python importing from the working folder says.
FOLDER_IMPORTS = ("runs Python with the working folder first on its import path (-m, -c), and the agent can write "
                  "there, so root would import the agent's module")
#: The program whose folder arguments are packages whatever their name.
INSTALLER = "installer"
#: ACL permissions that let someone change a file or what a folder holds.
ACL_WRITES = frozenset({"write", "append", "writeattr", "writeextattr", "writesecurity", "chown", "delete", "add_file",
                        "add_subdirectory", "delete_child"})
_ACL_TYPE_EXTENDED = 0x00000100
#: A missing word is read as a path when it has a slash, starts with "." or "~", or ends like a script or package.
PATH_SUFFIXES = (".sh", ".bash", ".zsh", ".command", ".py", ".rb", ".pl", ".js", ".mk", ".pkg", ".mpkg", ".app", ".dmg")
#: launchctl's service targets (``system/<label>``, ``gui/501/<label>`` …) look like relative paths but name a domain.
LAUNCHCTL_TARGETS = ("system/", "gui/", "user/", "login/", "pid/")
#: What the refusal of a path the agent could still create says, before the path.
NOT_YET = "names a path that does not exist yet in a folder the agent can write, so the agent could make it after your yes"
#: What the refusal of a file the agent could change says, before the path.
CHANGEABLE = "runs a file the agent can change, so it is not run as an administrator for an agent (run it yourself, or put it where only an administrator can change it)"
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


def _acl_allows(path: str) -> bool:
    """True when an ACL entry on *path* (the link itself, not its target) allows anyone a write-like permission
    (:data:`ACL_WRITES`); a deny entry (a home folder's ``everyone deny delete``) grants nothing."""
    import ctypes   # WHY here: only an administrator command reads ACLs
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_link_np.restype, libc.acl_get_link_np.argtypes = ctypes.c_void_p, [ctypes.c_char_p, ctypes.c_int]
    libc.acl_to_text.restype, libc.acl_to_text.argtypes = ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_void_p]
    libc.acl_free.argtypes = [ctypes.c_void_p]
    acl = libc.acl_get_link_np(os.fsencode(path), _ACL_TYPE_EXTENDED)
    if not acl:
        return False
    text = libc.acl_to_text(acl, None)
    entries = (ctypes.string_at(text).decode("utf-8", "replace") if text else "").splitlines()
    for pointer in (text, acl):
        if pointer:
            libc.acl_free(pointer)
    # An entry is "kind:id:name:number:allow|deny:perm,perm"; the header line starts with "!#acl".
    return any(fields[-2] == "allow" and ACL_WRITES & set(fields[-1].split(","))
               for fields in (entry.split(":") for entry in entries) if len(fields) >= 3)


def _held_by_root(path: str) -> bool:
    """True when *path*, and the file it resolves to, and every folder above each, belong to root, no one else may
    write them, and no ACL entry lets anyone write them."""
    for spelling in dict.fromkeys((os.path.abspath(path), os.path.realpath(path))):
        levels = [spelling, *map(str, Path(spelling).parents)]
        for level in levels:
            try:
                found = os.lstat(level) if level == spelling else os.stat(level)
            except OSError:
                return False
            if found.st_uid != 0 or found.st_mode & 0o022 or _acl_allows(level):
                return False
    return True


def _named_paths(argv: list[str]) -> list[str]:
    """Every word of *argv* that may name a path, and every value attached to an option (``--file=x``, ``-fx``);
    a bare program name is found on root's own PATH, so it is not one."""
    named = []
    for index, word in enumerate(argv):
        if index == 0 and "/" not in word:
            continue
        named.append(word)
        if word.startswith("-") and "=" in word:
            named.append(word.split("=", 1)[1])
        elif word.startswith("-") and not word.startswith("--") and len(word) > 2:
            named += [word[index:] for index in range(2, len(word))]   # grouped (-sf./x): a value may follow any letter
    return [path for path in named if path]


def _looks_like_path(word: str) -> bool:
    return "/" in word or word.startswith((".", "~")) or word.lower().endswith(PATH_SUFFIXES)


def _not_yet_creatable(path: str) -> bool:
    """True when *path* does not exist and the first folder above it that does is not held by root (the agent could
    create it between the person's yes and root's run: the re-review, High)."""
    if os.path.lexists(path):
        return False
    above = os.path.dirname(os.path.abspath(path))
    while not os.path.lexists(above) and above != "/":
        above = os.path.dirname(above)
    return not _held_by_root(above)


def _not_yet_path(argv: list[str], folder: str) -> str:
    """The first path-like word of *argv* (relative ones read in *folder*) that does not exist yet where the agent could
    make it, or ""."""
    launchctl = os.path.basename(argv[0]) == "launchctl"
    for word in _named_paths(argv):
        if launchctl and word.startswith(LAUNCHCTL_TARGETS):
            continue
        path = word if word.startswith("/") else os.path.join(folder, word)
        if _looks_like_path(word) and _not_yet_creatable(path):
            return path
    return ""


def _imports_from_folder(argv: list[str]) -> bool:
    """True when *argv* runs Python with -m or -c (alone or grouped, ``-Im``), before the script or module it names."""
    if not os.path.basename(argv[0]).startswith("python"):
        return False
    for word in argv[1:]:
        if not word.startswith("-") or word.startswith("--"):
            return False   # the script: what follows is its own
        if PYTHON_FOLDER_IMPORTS & set(word[1:]):
            return True
    return False


def _changeable_file(argv: list[str], folder: str) -> str:
    """The first path *argv* names (relative ones read in *folder*) that the agent could change: a file, or a folder
    that is a bundle or an installer's argument, not held by root; or ""."""
    installer = os.path.basename(argv[0]) == INSTALLER
    for word in _named_paths(argv):
        path = word if word.startswith("/") else os.path.join(folder, word)
        is_file = os.path.islink(path) or os.path.isfile(path)
        is_bundle = os.path.isdir(path) and (installer or path.rstrip("/").endswith(BUNDLE_SUFFIXES)
                                              or any(os.path.lexists(os.path.join(path, name)) for name in RUNNABLE_FOLDER_FILES))
        if (is_file or is_bundle) and not _held_by_root(path):
            return path
    return ""


def admin_refusal(argv: object, prompt: object, folder: str = "/") -> str:
    """Why *argv* is not run as an administrator in *folder* with *prompt* (see the module doc), or "" when it may be."""
    if not isinstance(argv, list) or not argv or not all(isinstance(word, str) and word for word in argv) or not isinstance(prompt, str):
        return "one command, as words, and the dialog's text"
    if argv[0].startswith("-"):
        return "sudo's own options (another user, a shell, the environment) are not run for an agent"
    if os.path.basename(argv[0]) in NOT_RUN_AS_ADMIN:
        return f"{os.path.basename(argv[0])} is not run as an administrator for an agent"
    if ASSIGNMENT.match(argv[0]):
        return "a first word NAME=value is a shell assignment, not a program; it is not run as an administrator"
    line = shlex.join(argv)
    for text, limit in ((line, MAX_ADMIN_COMMAND_CHARS), (prompt, MAX_ADMIN_PROMPT_CHARS)):
        if show_hidden(text, limit=len(text)) != text:
            return "the command holds characters the dialog would not show as themselves"
        if len(text) > limit:
            return f"longer than {limit} characters, too long for the dialog to show whole"
    if _imports_from_folder(argv) and not _held_by_root(folder):
        return f"{FOLDER_IMPORTS}: {folder}"
    changeable = _changeable_file(argv, folder)
    if changeable:
        return f"{CHANGEABLE}: {changeable}"
    missing = _not_yet_path(argv, folder)
    if missing:
        return f"{NOT_YET}: {missing}"
    return ""


def _relative_words(argv: list[str]) -> list[str]:
    return [word for word in argv if word in (".", "..") or word.startswith(("./", "../"))]


def run_as_admin(argv: list[str], prompt: str, folder: Optional[str] = None) -> tuple[int, str]:
    """Runs *argv* as an administrator, in *folder*, once the person types their password in the system's dialog
    showing *prompt* and "in <folder>"; ``(exit code, output)``. Refused requests run nothing (:data:`NOT_RUN`); a
    cancelled dialog is osascript's own error (-128)."""
    if folder is None and isinstance(argv, list) and _relative_words(argv):
        return NOT_RUN, f"blackbox: {', '.join(_relative_words(argv))} names a folder relative to where it runs; name the folder"
    folder = "/" if folder is None else folder
    shown = f"{prompt} — in {folder}" if isinstance(prompt, str) and isinstance(folder, str) else prompt
    refusal = _folder_refusal(folder) or admin_refusal(argv, shown, folder)
    if refusal:
        return NOT_RUN, f"blackbox: {refusal}"
    env = {"HOME": os.path.expanduser("~"), "USER": os.environ.get("USER", ""), "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
    try:
        entered = shlex.quote(folder)
        line = f'cd -- {entered} && [ "$(pwd -P)" = {entered} ] && {shlex.join(argv)}'
        done = subprocess.run([*admin_command_lines(), line, shown], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", env=env, timeout=ADMIN_TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        return 124, "blackbox: nobody answered the password dialog; nothing ran"
    return done.returncode, (done.stdout + done.stderr)[:MAX_OUTPUT_CHARS]


#: The exit code osascript ends with when its script raised an error, the person's cancel included.
OSASCRIPT_ERROR = 1
#: AppleScript's "User canceled." error number, which osascript prints last, as ``(-128)``, when the person closes the
#: password dialog without typing it. WHY the number and not the words: the words follow the Mac's language.
CANCELLED = "(-128)"


def admin_dialog_cancelled(code: int, output: str) -> bool:
    """Whether :func:`run_as_admin`'s ``(code, output)`` says the person cancelled the password dialog (nothing ran).

    osascript ends a failed ``do shell script`` with the error's number in brackets: a command that ran and failed
    ends ``(<its exit code>)``, 0 to 255, so only the dialog's own cancel ends ``(-128)``. A refusal (:data:`NOT_RUN`), a
    timeout (124) or an output cut at :data:`MAX_OUTPUT_CHARS` (its end is not osascript's) is never a cancel."""
    return (code == OSASCRIPT_ERROR and isinstance(output, str) and len(output) < MAX_OUTPUT_CHARS
            and output.rstrip().endswith(CANCELLED))

__all__ = [
    "ADMIN_TIMEOUT_SECONDS",
    "ASSIGNMENT",
    "CANCELLED",
    "CHANGEABLE",
    "FOLDER_IMPORTS",
    "LAUNCHCTL_TARGETS",
    "MAX_ADMIN_COMMAND_CHARS",
    "MAX_ADMIN_PROMPT_CHARS",
    "NOT_RUN",
    "NOT_RUN_AS_ADMIN",
    "NOT_YET",
    "OSASCRIPT",
    "OSASCRIPT_ERROR",
    "PATH_SUFFIXES",
    "PYTHON_FOLDER_IMPORTS",
    "RUNNABLE_FOLDER_FILES",
    "admin_command_lines",
    "admin_dialog_cancelled",
    "admin_refusal",
    "run_as_admin",
    "run_script",
]
