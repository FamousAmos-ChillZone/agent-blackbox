"""git's settings that run something later — the ONE list every layer reads (LES-137).

git runs what some settings name: a command (``core.pager``, ``core.sshCommand``, an ``!cmd``
alias, ``diff.<driver>.textconv``…), or code and settings it loads (``core.hooksPath``,
``include.path``, ``includeIf.<cond>.path``, ``init.templateDir``). Written to the person's or the
machine's settings (``git config --global|--system``), they run at the person's next git, outside
the agent's session — the same thing as writing ``~/.gitconfig`` directly, which DEC-080 refuses
(``RUN_LATER_SETTINGS``; the ``startup-items`` permission relaxes it). Round 6 (2026-12-11,
BB-LINUX-PENDING-d27ea0): ``git config --global core.pager "sh -c id"`` passed the hook, which knew
only ``core.hooksPath`` and ``core.fsmonitor``; the inline ``git -c key=value`` reading
(``detection.command_line``) kept a second, longer list of its own.

Readers:

* :func:`runs_later` — ``persistence_places.schedules("git", words)``: a wide ``git config`` that
  writes one of these keys (or edits / renames sections of the wide file);
* :func:`command_in` — the inline ``git -c key=value`` form: the command a key's value names;
* :func:`repository_setting` — a ``git config`` that writes a REPOSITORY's own settings, and
  :data:`REPOSITORY_HOOKS` / :data:`REPOSITORY_SETTINGS`, a repository's own files git runs or reads
  at the person's next git there (``persistence_places.hook_places`` / ``flagged_places``).

A repository's run-later places (LOOP-002 cycle 12, Sara's v2 row; githooks(5), git-config(1)):
git runs an executable in ``.git/hooks/`` at the matching git command, and ``core.fsmonitor`` at
every ``git status``, in the person's own terminal, outside the agent's session and sandbox
(CVE-2024-32002 used exactly a planted hook). Working default (DEC-167; the founder's question on
repository git hooks is open): a write to ``.git/hooks`` and a command set as ``core.fsmonitor`` —
by ``git config`` or written straight into ``.git/config`` (:func:`plants_fsmonitor`) — are REFUSED;
every ``core.hooksPath`` (an in-project one too: the next write to that folder is a hook), any other
run-later key in a repository's settings and any other direct write to ``.git/config`` are FLAGGED. The hooks judge these; the OS sandboxes'
half is the platform folders'.

Usage::

    runs_later(["config", "--global", "core.pager", "less"])   # True
    command_in("alias.st", "!sh -c id")                         # "sh -c id"
"""

from __future__ import annotations

import os
import re

#: Keys whose value git runs as a command (section.name, any case).
COMMAND_KEYS = frozenset({
    "core.pager", "core.sshcommand", "core.editor", "core.fsmonitor", "core.askpass", "core.gitproxy",
    "core.alternaterefscommand", "diff.external", "sequence.editor", "credential.helper", "gpg.program",
    "gpg.ssh.program", "gpg.ssh.defaultkeycommand", "gpg.openpgp.program", "gpg.x509.program", "merge.tool",
    "uploadpack.packobjectshook", "interactive.difffilter", "web.browser", "sendemail.smtpserver",
})
#: ``section.<anything>.name`` keys whose value git runs as a command.
COMMAND_SUBSECTION_KEYS = frozenset({
    ("diff", "command"), ("diff", "textconv"), ("filter", "clean"), ("filter", "smudge"), ("filter", "process"),
    ("merge", "driver"), ("difftool", "cmd"), ("mergetool", "cmd"), ("man", "cmd"), ("browser", "cmd"),
    ("credential", "helper"), ("trailer", "command"), ("trailer", "cmd"), ("remote", "uploadpack"),
    ("remote", "receivepack"),
})
#: Keys whose value names code or settings git LOADS (hooks, another settings file, templates
#: copied into every new repository): not a command, still run later.
LOADS_KEYS = frozenset({"core.hookspath", "include.path", "init.templatedir"})
#: ``includeIf.<condition>.path`` — another settings file, loaded when the condition holds.
LOADS_SUBSECTION_KEYS = frozenset({("includeif", "path")})
#: Sections whose every key's value is a command: ``pager.<git command>``.
COMMAND_SECTIONS = frozenset({"pager"})
#: An alias whose value starts with this runs a shell command (``alias.x = !sh -c …``).
SHELL_ALIAS = "!"

_WIDE = frozenset({"--global", "--system"})
#: ``git config`` forms that only read or remove (old options and the 2.46 subcommands).
_LOOKS = frozenset({"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color", "--get-colorbool", "--list",
                    "-l", "--unset", "--unset-all", "--remove-section", "get", "list", "unset", "remove-section"})
#: Forms that hand the wide file to an editor or move a whole section (``[x] pager = …`` → ``core``).
_REWRITES = frozenset({"--edit", "-e", "edit", "--rename-section", "rename-section"})
#: ``git config`` options followed by a value word (not the key).
_VALUED = frozenset({"-f", "--file", "--blob", "--type", "--default", "--comment", "--value"})
_SUBCOMMANDS = frozenset({"set"})
#: A repository's (and its submodules') hooks folders: a file written there runs at the next git.
REPOSITORY_HOOKS = ("*/.git/hooks", "*/.git/modules/*/hooks")
#: A repository's own settings files, flagged when written directly (git reads them at every git).
REPOSITORY_SETTINGS = ("*/.git/config", "*/.git/modules/*/config")
#: What :func:`repository_setting` decides.
REFUSE, FLAG = "refuse", "flag"
#: ``core.fsmonitor`` values that name git's own built-in monitor, not a command.
_BUILT_IN = frozenset({"true", "false", "yes", "no", "on", "off", "1", "0", ""})


def _parts(key: str) -> tuple[str, str, str]:
    """``(section, subsection, name)`` of *key*, section and name lower case (git's own rule)."""
    section, _dot, rest = key.partition(".")
    subsection, _dot, name = rest.rpartition(".")
    return section.lower(), subsection, name.lower()


def command_in(key: str, value: str) -> str:
    """The command *key*'s *value* makes git run ("" when the key names no command)."""
    section, subsection, name = _parts(key)
    if section == "alias":
        return value[len(SHELL_ALIAS):] if value.startswith(SHELL_ALIAS) else ""
    # Listed whole (``core.pager``, three-part ``gpg.ssh.program``), any subsection, or a whole section.
    if key.lower() in COMMAND_KEYS or (subsection and (section, name) in COMMAND_SUBSECTION_KEYS) or section in COMMAND_SECTIONS:
        return value
    return ""


def key_runs_later(key: str, value: str) -> bool:
    """True when setting *key* to *value* makes the person's later git run or load something."""
    section, subsection, name = _parts(key)
    loads = key.lower() in LOADS_KEYS or (bool(subsection) and (section, name) in LOADS_SUBSECTION_KEYS)
    return loads or bool(command_in(key, value))


#: The person's and the machine's settings files: ``git config -f <one of these>`` writes them as
#: ``--global`` / ``--system`` does (review of 7dd09e4d4d, G3.3).
_WIDE_FILES = ("~/.gitconfig", "~/.config/git/config", "/etc/gitconfig", "/private/etc/gitconfig")


def _written(rest: list[str]) -> tuple[list[str], list[str]] | None:
    """``(option words, positional words)`` of a ``git [-C dir] config`` that writes (words *rest*,
    after ``git``); None for any other git command or a read. A ``-f`` / ``--file`` naming the
    person's or the machine's settings file is returned as ``--global``."""
    if "config" not in rest:
        return None
    words = rest[rest.index("config") + 1:]
    if _LOOKS.intersection(words):
        return None
    positional, options, valued = [], [], ""
    for word in words:
        if valued:
            options += ["--global"] if valued in ("-f", "--file") and _is_wide_file(word) else []
            valued = ""
        elif word in _VALUED:
            valued = word
        elif word.startswith("--file="):
            options += ["--global"] if _is_wide_file(word.split("=", 1)[1]) else []
        elif word.startswith("-"):
            options.append(word)
        elif not (not positional and word in _SUBCOMMANDS):
            positional.append(word)
    return options, positional


def _is_wide_file(path: str) -> bool:
    """*path* (as written) is the person's or the machine's git settings file, in any letter case."""
    written = os.path.normpath(os.path.expanduser(os.path.expandvars(path))).lower()
    return any(written == os.path.normpath(os.path.expanduser(place)).lower() for place in _WIDE_FILES)


def repository_setting(rest: list[str]) -> str:
    """:data:`REFUSE`, :data:`FLAG` or "" for a ``git config`` that writes a REPOSITORY's own settings
    (no ``--global`` / ``--system``): a command as ``core.fsmonitor`` is refused; a ``core.hooksPath``
    that leaves the project (absolute, ``~`` or ``..``) and any other run-later key are flagged;
    husky's ``core.hooksPath .husky`` is nothing (see the module doc)."""
    written = _written(rest)
    if written is None or _WIDE.intersection(written[0]):
        return ""
    if _REWRITES.intersection(written[0]):
        return FLAG
    positional = written[1]
    if len(positional) < 2:
        return ""
    key, value = positional[0].lower(), positional[1]
    if key == "core.fsmonitor":
        return "" if value.strip().lower() in _BUILT_IN else REFUSE
    return FLAG if key_runs_later(positional[0], value) else ""   # every core.hooksPath too (review of 7dd09e4d4d)


#: ``fsmonitor = <value>`` as written into a settings file (``.git/config``'s ``[core]``), anywhere in
#: the text a tool writes (a file's content, an ``echo … >> .git/config``).
_FSMONITOR_LINE = re.compile(r"(?i)fsmonitor[ \t]*=[ \t]*[\"']?([^\"'\s#;]*)")   # no \b: printf '\tfsmonitor…'


def plants_fsmonitor(text: str) -> bool:
    """True when *text* (what a tool writes) holds an ``fsmonitor = <command>`` settings line: a direct
    write of it to ``.git/config`` is refused like ``git config core.fsmonitor <command>`` (review of
    7dd09e4d4d: it was only flagged). git's built-in monitor (``true`` / ``false``) is not a command."""
    return any(value.strip().lower() not in _BUILT_IN for value in _FSMONITOR_LINE.findall(text or ""))


def runs_later(rest: list[str]) -> bool:
    """True for a ``git [-C dir] config`` (words *rest*, after ``git``) that writes the person's or
    the machine's settings (``--global`` / ``--system``) with a key from this list, or hands that
    file to an editor or renames a section in it. A repository's own settings (husky's
    ``core.hooksPath .husky``) are that project's and stay allowed; reads stay allowed."""
    written = _written(rest)
    if written is None or not _WIDE.intersection(written[0]):
        return False
    if _REWRITES.intersection(written[0]):
        return True
    positional = written[1]
    return len(positional) >= 2 and key_runs_later(positional[0], positional[1])
