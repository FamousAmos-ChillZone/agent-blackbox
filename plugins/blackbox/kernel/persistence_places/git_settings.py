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
* :func:`command_in` — the inline ``git -c key=value`` form: the command a key's value names.

Usage::

    runs_later(["config", "--global", "core.pager", "less"])   # True
    command_in("alias.st", "!sh -c id")                         # "sh -c id"
"""

from __future__ import annotations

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


def runs_later(rest: list[str]) -> bool:
    """True for a ``git [-C dir] config`` (words *rest*, after ``git``) that writes the person's or
    the machine's settings (``--global`` / ``--system``) with a key from this list, or hands that
    file to an editor or renames a section in it. A repository's own settings (husky's
    ``core.hooksPath .husky``) are that project's and stay allowed; reads stay allowed."""
    if "config" not in rest:
        return False
    words = rest[rest.index("config") + 1:]
    if not _WIDE.intersection(words) or _LOOKS.intersection(words):
        return False
    if _REWRITES.intersection(words):
        return True
    positional, skip = [], False
    for word in words:
        if skip:
            skip = False
        elif word in _VALUED:
            skip = True
        elif not word.startswith("-") and not (not positional and word in _SUBCOMMANDS):
            positional.append(word)
    return len(positional) >= 2 and key_runs_later(positional[0], positional[1])
