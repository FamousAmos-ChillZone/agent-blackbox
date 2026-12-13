"""Empty placeholders for the startup places that do not exist yet (design "Linux deep layers"
§1.3, founder decision F1). A mount needs something to cover, so a place missing when an agent
starts is NOT closed inside — and an agent could create ``~/.config/systemd/user/evil.service``.
Blackbox therefore creates, in the person's home only:

* every missing startup FOLDER (empty, mode 0700) — an empty folder starts nothing;
* the missing startup FILES whose empty form is a no-op (:data:`NOOP_FILES`: zsh's files,
  ``.bashrc``, ``.bash_logout``, ``.xprofile``, ``.xsessionrc``, ``.pam_environment``, the
  authorized-keys files), and the run-later settings files DEC-080 refuses
  (``persistence_places.RUN_LATER_SETTINGS``: git's ``~/.gitconfig`` and ``~/.config/git/config`` —
  an empty one sets nothing; round 6, BB-LINUX-PENDING-d27ea0: a missing ``~/.gitconfig`` was
  CREATED inside with ``core.pager = sh -c id``);
* the missing startup files whose mere EXISTENCE changes what runs, each with a fixed content that
  does exactly what its absence does (:data:`EQUIVALENT_FILES`): ``.bash_profile`` reads
  ``.bash_login`` else ``.profile`` (bash stops at the first of the three that exists),
  ``.bash_login`` reads ``.profile``, ``.ssh/rc`` runs ``/etc/ssh/sshrc`` else sshd's own xauth step
  (sshd runs ``~/.ssh/rc`` INSTEAD of them). WHY (security finding, HIGH): an agent could create a
  missing ``~/.profile``, ``~/.bash_profile``, ``~/.ssh/rc`` or ``config.fish`` inside the sandbox,
  and it ran outside at the person's next login.

Each placeholder made is recorded (:data:`MANIFEST`) — and every folder above it this created —
so an uninstall (:func:`remove`) takes back the ones still empty and nothing else: a file the
person has since written in, or a folder they put something in, stays (KI-677).

Usage::

    made = ensure(places, home, manifest_path)     # the placeholders created now
    gone = remove(manifest_path)                   # uninstall: the still-empty ones, deepest first
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from ......kernel import persistence_places
from ......kernel.bounded_files import atomic_write, read_small_text
from ...places import Places

MANIFEST = "placeholders.json"
#: Startup files, relative to home, whose empty form changes nothing.
#: ``.config/mimeapps.list`` too (KI-672): an empty one names no default application, and a missing
#: one could be CREATED inside to make the desktop open a file type or a link with an agent's program.
NOOP_FILES = (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bashrc", ".bash_logout", ".xprofile",
              ".xsessionrc", ".pam_environment", ".ssh/authorized_keys", ".ssh/authorized_keys2", ".config/mimeapps.list",
              ".profile", ".ssh/environment", ".ssh/config", ".config/fish/config.fish")
#: Startup files, relative to home, whose EXISTENCE changes what runs, with the content that does what
#: their absence does (bash(1) INVOCATION; sshd(8) SSHRC). An uninstall removes one only while it still
#: holds exactly this.
EQUIVALENT_FILES = {
    ".bash_profile": "# Blackbox placeholder: does what bash does when there is no ~/.bash_profile.\n"
                     "if [ -f ~/.bash_login ] && [ -r ~/.bash_login ]; then . ~/.bash_login; elif [ -f ~/.profile ] && [ -r ~/.profile ]; then . ~/.profile; fi\n",
    ".bash_login": "# Blackbox placeholder: does what bash does when there is no ~/.bash_login.\n"
                   "if [ -f ~/.profile ] && [ -r ~/.profile ]; then . ~/.profile; fi\n",
    ".ssh/rc": "# Blackbox placeholder: does what sshd does when there is no ~/.ssh/rc.\n"
               "if [ -r /etc/ssh/sshrc ]; then exec /bin/sh /etc/ssh/sshrc; fi\n"
               "if read proto cookie && [ -n \"$DISPLAY\" ]; then\n"
               "  case $DISPLAY in localhost:*) d=\"unix:${DISPLAY#localhost:}\";; *) d=$DISPLAY;; esac\n"
               "  printf 'remove %s\\nadd %s %s %s\\n' \"$d\" \"$d\" \"$proto\" \"$cookie\" | xauth -q -\n"
               "fi\n",
}
MAX_MANIFEST_BYTES = 256 * 1024


def _inside(path: str, home: str) -> bool:
    return path.startswith(home.rstrip("/") + "/")


def wanted(places: Places, home: str) -> tuple[list[str], list[str]]:
    """``(folders, files)`` placeholders *places* needs in *home* (missing ones only)."""
    folders = [path for path in places.startup_folders if _inside(path, home) and not os.path.lexists(path)]
    noop = {os.path.join(home.rstrip("/"), name) for name in (*NOOP_FILES, *EQUIVALENT_FILES)} | _refused_settings_files(home)
    files = [path for path in (*places.startup_files, *places.no_write_files) if path in noop and not os.path.lexists(path)]
    return list(dict.fromkeys(folders)), list(dict.fromkeys(files))


def _refused_settings_files(home: str) -> set[str]:
    """The person's run-later settings files DEC-080 refuses, from the ONE table (LES-137). Every
    group decided REFUSE there must be a file whose empty form sets nothing."""
    return {place.replace("{home}", home.rstrip("/")) for setting in persistence_places.RUN_LATER_SETTINGS
            if setting.choice == persistence_places.REFUSE for place in setting.places
            if place.startswith("{home}/") and "*" not in place}


def recorded(manifest: Path) -> list[str]:
    """The placeholders Blackbox made so far."""
    try:
        rows = json.loads(read_small_text(str(manifest), MAX_MANIFEST_BYTES) or "[]")
    except ValueError:
        return []
    return [row for row in rows if isinstance(row, str)] if isinstance(rows, list) else []


def ensure(places: Places, home: str, manifest: Path) -> list[str]:
    """Creates the placeholders *places* needs and records them in *manifest*; answers the new ones.
    Fail-open: one that can not be made is skipped (the hooks and the watch still cover it)."""
    folders, files = wanted(places, home)
    made: list[str] = []
    for folder in folders:
        try:
            made += _make_folder(folder, home)
        except OSError:
            continue
    for path in files:
        try:
            parents = _make_folder(os.path.dirname(path), home)
            made += parents
            _write_new(path, _content(path, home), _mode(path, home))
            made.append(path)
        except OSError:
            continue
    if made:
        atomic_write(manifest, json.dumps(list(dict.fromkeys(recorded(manifest) + made))), mode=0o644)
    return made


#: A placeholder's mode, whatever the umask: ssh(1) refuses a group-writable ~/.ssh/config, and under
#: Fedora's and RHEL's umask 002 a plain create came out 0664 (review).
SSH_MODE = 0o600
FILE_MODE = 0o644


def _mode(path: str, home: str) -> int:
    return SSH_MODE if path.startswith(os.path.join(home.rstrip("/"), ".ssh") + "/") else FILE_MODE


def _write_new(path: str, text: str, mode: int) -> None:
    """Creates *path* (never through a link, never over anything there) holding *text* with exactly
    *mode*: the umask is overridden by fchmod."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), mode)
    try:
        os.fchmod(fd, mode)
        data = text.encode("utf-8")
        if os.write(fd, data) != len(data):
            raise OSError(f"{path}: a short write")
    except BaseException:
        # WHY (review): an empty or cut .bash_profile left by a full disk would stop bash reading
        # .profile, unrecorded. The file this call just made is taken back.
        os.unlink(path)
        raise
    finally:
        os.close(fd)


def _content(path: str, home: str) -> str:
    """What the placeholder at *path* holds: "" for a no-op one, else its :data:`EQUIVALENT_FILES` text."""
    return next((text for name, text in EQUIVALENT_FILES.items() if path == os.path.join(home.rstrip("/"), name)), "")


def _still_ours(path: str, size: int) -> bool:
    """*path* (a regular file of *size* bytes) still holds exactly what Blackbox wrote."""
    if size == 0:
        return True
    texts = [text for name, text in EQUIVALENT_FILES.items() if path.endswith("/" + name)]
    if not texts or size > max(len(text.encode()) for text in texts):
        return False
    return read_small_text(path, size, nofollow=True) in texts


def _make_folder(folder: str, home: str) -> list[str]:
    """Makes *folder* (mode 0700) and every missing folder above it inside *home*; answers the ones
    made, outermost first (an uninstall takes back each that is still empty)."""
    missing = []
    here = folder
    while _inside(here, home) and not os.path.lexists(here):
        missing.append(here)
        here = os.path.dirname(here)
    for each in reversed(missing):
        os.mkdir(each, 0o700)
    return list(reversed(missing))


def remove(manifest: Path) -> list[str]:
    """Takes back every placeholder *manifest* recorded that is still what Blackbox made — an empty
    regular file or one holding exactly its :data:`EQUIVALENT_FILES` text, an empty folder (deepest first, so a folder emptied by the step before goes too) —
    then the manifest; answers what went. Never follows a link, never removes anything with
    content. Fail-open: one that can not be removed is left."""
    gone = []
    for path in sorted(recorded(manifest), key=lambda each: each.count("/"), reverse=True):
        try:
            facts = os.lstat(path)
            if stat.S_ISREG(facts.st_mode) and _still_ours(path, facts.st_size):
                os.unlink(path)
            elif stat.S_ISDIR(facts.st_mode) and not os.listdir(path):
                os.rmdir(path)
            else:
                continue
            gone.append(path)
        except OSError:
            continue
    manifest.unlink(missing_ok=True)
    return gone


__all__ = ["EQUIVALENT_FILES", "MANIFEST", "NOOP_FILES", "ensure", "recorded", "remove", "wanted"]
