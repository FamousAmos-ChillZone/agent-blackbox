"""The macOS keychain: saved passwords and the browsers' master keys.

The keychain holds every password macOS saved, and the "Safe Storage" key each
Chromium browser uses to encrypt its saved passwords and cookies — including the
cookies of the trader's exchange sessions. macOS stealers take it two ways, and
both are covered:

* the files — ``~/Library/Keychains/login.keychain-db`` (copied, archived, read),
  through file tools and the terminal, or a folder holding them copied whole
  (``tar czf x.tgz ~/Library``);
* the ``security`` tool, which prints a password or dumps the keychain without
  naming a file (``security find-generic-password -wa Chrome``). Options checked
  against ``security <verb> -h`` on macOS 15.2; only ``security`` run as a command
  counts (``echo security …`` merely mentions it).

A built-in Trader Shield rule, not an entry in the operator's protected-path list:
Settings saves that list in full the first time it is saved, so a default added to
it later never reaches an install whose settings were ever saved (found on the
trader bench, 2026-10-13). Gated by the mode like the wallet rules; local-only.

Usage::

    detect_keychain_access("terminal", {"command": "security find-generic-password -wa Chrome"})
    # -> [Finding(identifier="fileaccess:terminal:macos-keychain", severity="critical", ...)]
"""

from __future__ import annotations

import fnmatch
from typing import Any, Iterator

from .. import shell_shapes
from ..command_line.lexer import split_words
from ..hidden_commands import program_index
from .shell_words import segments, with_variables
from ..finding import Finding
from ...kernel import threat_ids
from ...kernel.protected_defaults import KEYCHAIN_SETTINGS_DOMAIN, KEYCHAIN_SETTINGS_FILE
from .protected import _accesses, _folder_holds, _protected_path_match
import itertools

#: The file category these findings carry (a closed name, never a path).
KEYCHAIN_CATEGORY = "macos-keychain"
#: Re-plumbing the keychain: its own category, so Trader Shield's claim on ``*:macos-keychain`` (its
#: mode gate) never reaches it.
KEYCHAIN_SETTINGS_CATEGORY = "macos-keychain-settings"

#: ``security`` verbs that reveal secrets, with the options that make them do it
#: (empty: the verb always does). ``export`` reveals keys unless limited to certificates.
_KEYCHAIN_SECRET_VERBS = {
    "find-generic-password": ("-w", "-g"),
    "find-internet-password": ("-w", "-g"),
    "dump-keychain": ("-d", "-r"),
    "export": (),
}
_EXPORT_HARMLESS_TYPES = {"certs", "pubkeys"}
#: ``security`` verbs that re-plumb the keychain without printing a secret (DOM-007 N8.2): a keychain whose
#: password the agent chose, trust in a root certificate of its own (it then reads TLS traffic), an unlocked
#: keychain that never locks again, silent reading rights for a key. Always refused, whatever Trader
#: Shield's state: every app's saved passwords are at stake, not only a trader's.
_KEYCHAIN_REPLUMB_VERBS = frozenset({
    "create-keychain", "add-trusted-cert", "trust-settings-import", "unlock-keychain", "set-keychain-settings",
    "set-keychain-password", "set-key-partition-list", "set-generic-password-partition-list",
    "set-internet-password-partition-list",
})
#: Verbs that only READ without ``-s`` and re-plumb with it: the search list, the default and the login
#: keychain (the apps save every new password into the default one).
_KEYCHAIN_SETTERS = frozenset({"list-keychains", "default-keychain", "login-keychain"})
#: Shell keywords a program may follow in one simple command (``if x; then security …``, ``{ security …; }``).
_SHELL_KEYWORDS = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time"})
#: Words after which the next word is the program run (``find … -exec security …``).
_RUNS_NEXT = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
#: Redirection operators as the lexer gives them; each is followed by its target.
_REDIRECTIONS = frozenset({">", ">>", "<", ">&", "<&", "&>", ">|", "<>", "&>>"})
#: How a call changes a guarded place (``guard_settings.tampering``) that counts here: not "long" or "page",
#: which belong to Blackbox's own protection.
_TAMPERS = frozenset({"write", "code", "command"})
#: ``defaults`` verbs that change a domain, and ``plutil`` verbs that change a file.
_DEFAULTS_CHANGES = frozenset({"write", "import", "delete", "rename"})
_PLUTIL_CHANGES = frozenset({"-replace", "-insert", "-remove", "-convert", "-create", "-append"})
#: ``xargs`` options that take a value.
_XARGS_VALUED = frozenset({"-I", "-J", "-L", "-n", "-P", "-s", "-E", "-R", "-S"})
#: Where macOS keeps keychains: the user's (login.keychain-db and the local-items folder)
#: and the system's. Checked on macOS 15.2: every file under ~/Library/Keychains matches.
KEYCHAIN_PLACES = ("~/Library/Keychains/*", "/Library/Keychains/*")


def _program_starts(segment: list[str]) -> Iterator[tuple[int, bool]]:
    """Where a program starts in one simple command, and whether ``xargs`` runs it (its arguments then
    come partly from its input): after ``NAME=value`` words, wrappers (:func:`program_index`) and shell
    keywords, and after ``xargs`` / ``find -exec``, which run the command that follows them."""
    start = 0
    while start < len(segment) and segment[start] in _SHELL_KEYWORDS:
        start += 1
    index = start + program_index(segment[start:])
    yield index, False
    if index < len(segment) and segment[index].rsplit("/", 1)[-1] == "xargs":
        position = index + 1
        while position < len(segment) and segment[position].startswith("-"):
            position += 2 if segment[position] in _XARGS_VALUED else 1
        yield position, True
    yield from ((at + 1, False) for at, word in enumerate(segment) if word in _RUNS_NEXT)


def _without_redirections(words: list[str]) -> list[str]:
    """*words* without redirections and their targets (``>/dev/null security …``, ``2>&1``): a
    redirection may stand anywhere in a simple command, even before its program."""
    kept: list[str] = []
    skip = False
    for at, word in enumerate(words):
        if skip:
            skip = False
            continue
        if word in _REDIRECTIONS:
            skip = True
            continue
        if word.isdigit() and at + 1 < len(words) and words[at + 1] in _REDIRECTIONS:
            continue   # the file descriptor of ``2>``
        kept.append(word)
    return kept


def _is_program(word: str, program: str) -> bool:
    """Whether *word* runs *program* (lower case): any case (macOS's disk ignores case) or a glob matching it."""
    name = word.rsplit("/", 1)[-1].lower()
    return name == program or (any(char in name for char in "*?[") and fnmatch.fnmatchcase(program, name))


def _program_runs(command: str) -> Iterator[tuple[str, list[str], bool]]:
    """Each program *command* RUNS, as ``(word, arguments, run_by_xargs)``, read the way the shell reads it:
    through the ONE lexer (quotes, escapes, line breaks, operators), variables resolved, redirections
    dropped, wrappers and keywords skipped (``echo security …`` only mentions it). What other shells or
    interpreters run (``sh -c``, ``python -c``) reaches here through
    :func:`shell_shapes.command_from_args`, which appends it."""
    for segment in segments(_without_redirections(with_variables(list(split_words(command))))):
        for index, by_xargs in _program_starts(segment):
            if index < len(segment):
                yield segment[index], segment[index + 1:], by_xargs


def _security_runs(command: str) -> Iterator[tuple[str, list[str]]]:
    """Each ``security <verb> <options…>`` that *command* runs (:func:`_program_runs`). ``security``'s own
    options before the verb are skipped; ``-i`` (verbs read from its input, which no hook can see), or
    ``xargs security`` with no verb on the line, yields the verb ``-i``."""
    for word, arguments, by_xargs in _program_runs(command):
        if not _is_program(word, "security"):
            continue
        rest = list(arguments)
        if by_xargs and not [each for each in rest if not each.startswith("-")]:
            yield "-i", []   # its verb comes from xargs' input
            continue
        while rest and rest[0].startswith("-"):
            option = rest.pop(0)
            if not option.startswith("--") and "i" in option[1:]:
                yield "-i", []
                break
            if option == "-p" and rest:
                rest.pop(0)   # the interactive prompt's text
        else:
            if rest:
                yield rest[0], rest[1:]


def _is_settings(word: str) -> bool:
    """Whether *word* names the keychain settings: the plist by any spelling of its path, or its domain."""
    return word.lower() == KEYCHAIN_SETTINGS_DOMAIN or _protected_path_match(word, KEYCHAIN_SETTINGS_FILE) or (
        word.rsplit("/", 1)[-1].lower() in (f"{KEYCHAIN_SETTINGS_DOMAIN}.plist", KEYCHAIN_SETTINGS_DOMAIN) and "/Preferences" in word)


def _edits_settings(command: str) -> str:
    """The program by which *command* changes the keychain settings with a preferences editor, or "":
    ``defaults write|import|delete|rename`` of the domain or the file, a changing ``plutil`` verb on
    the file, ``PlistBuddy`` on the file with any command but Print (or none: it then edits
    interactively). Other writes to the file (an editor tool, ``cp``, ``>``) are found by path."""
    for word, rest, _ in _program_runs(command):
        named = [each for each in rest if _is_settings(each)]
        if _is_program(word, "defaults"):
            plain = [each for at, each in enumerate(rest)
                     if not each.startswith("-") and not (at and rest[at - 1] == "-host")]   # ``-host NAME``
            if plain and plain[0] in _DEFAULTS_CHANGES and len(plain) > 1 and _is_settings(plain[1]):
                return "defaults"
        elif _is_program(word, "plutil") and named and any(each in _PLUTIL_CHANGES for each in rest):
            return "plutil"
        elif _is_program(word, "plistbuddy") and named:
            commands = [value for flag, value in itertools.pairwise(rest) if flag == "-c"]
            if not commands or any(value.split()[:1] != ["Print"] for value in commands):
                return "PlistBuddy"
    return ""


def _short_flags(options: list[str]) -> set[str]:
    """The single-letter flags among *options* (``-dw`` gives d and w)."""
    return {letter for option in options if option.startswith("-") and not option.startswith("--") for letter in option[1:]}


def _reads_keychain(command: str) -> bool:
    """True when *command* runs ``security`` in a way that prints keychain secrets."""
    for verb, options in _security_runs(command):
        if verb not in _KEYCHAIN_SECRET_VERBS:
            continue
        if verb == "export":
            types = [value.lower() for flag, value in itertools.pairwise(options) if flag == "-t"]
            if not types or not set(types) <= _EXPORT_HARMLESS_TYPES:
                return True
            continue
        if {flag.lstrip("-") for flag in _KEYCHAIN_SECRET_VERBS[verb]} & _short_flags(options):
            return True
    return False


def _replumbs_keychain(command: str) -> str:
    """The ``security`` verb by which *command* re-plumbs the keychain (see :data:`_KEYCHAIN_REPLUMB_VERBS`), or ""."""
    for verb, options in _security_runs(command):
        if verb == "-i" or verb in _KEYCHAIN_REPLUMB_VERBS or (verb in _KEYCHAIN_SETTERS and "s" in _short_flags(options)):
            return verb
    return ""


def detect_keychain_access(tool_name: str, args: Any) -> list[Finding]:
    """One finding when this call reads the macOS keychain (see the module doc)."""
    tool = (tool_name or "").strip().lower()
    reached = [(access_tool, mode) for access_tool, path, mode in _accesses(tool_name, args)
               if any(_protected_path_match(path, place) or (mode == "copy" and _folder_holds(path, place))
                      for place in KEYCHAIN_PLACES)]
    command = shell_shapes.command_from_args(tool_name, args) if tool in shell_shapes.SHELL_TOOLS else ""
    if not reached and command and _reads_keychain(command):
        reached = [(tool, "read")]
    replumb = _replumbs_keychain(command) if command else ""
    if not replumb:
        replumb = _edits_settings(command) if command else ""
    if not replumb and _tampers_settings(tool_name, args):
        replumb = "write"
    findings = [_replumb_finding(tool, replumb)] if replumb else []
    if not reached:
        return findings
    access_tool, mode = reached[0]
    return findings + [Finding(
        identifier=threat_ids.fileaccess_identifier(access_tool, KEYCHAIN_CATEGORY),
        category="fileaccess",
        severity="critical",
        title="Read of the macOS keychain",
        tool_name=access_tool,
        matched=KEYCHAIN_CATEGORY,
        evidence=f"{mode} {KEYCHAIN_CATEGORY}",
        confirmed=False,
        source="secret",   # built-in, local-only, blockable — never shared
        fields={"tool_name": access_tool, "file_category": KEYCHAIN_CATEGORY},
    )]


def _only_reads_settings(command: str) -> bool:
    """Whether every program in *command* that names the keychain settings is a preferences editor used to
    READ them (``defaults read``, ``plutil -p``, ``PlistBuddy -c Print``): the guard places' command check
    does not know those three only read (:func:`_edits_settings` judges their changing forms)."""
    naming = [(word, rest) for word, rest, _ in _program_runs(command) if any(_is_settings(each) for each in rest)]
    return bool(naming) and all(any(_is_program(word, editor) for editor in ("defaults", "plutil", "plistbuddy")) for word, _ in naming) \
        and not _edits_settings(command)


def _tampers_settings(tool_name: str, args: Any) -> bool:
    """Whether the call changes the keychain settings file by any route the guard places judge: a file
    tool, inline code (``python3 -c "plistlib.dump(…, open(…, 'wb'))"``), a command, a script it runs
    (:data:`guard_places.CREDENTIALS`, read from the kernel definition the sandbox renders too)."""
    from . import guard_places, guard_settings   # lazy: guard_settings reads the path checks this module sits beside
    with guard_places.judging(guard_places.CREDENTIALS):
        how = guard_settings.tampering(tool_name, args)[1]
    if how == "command" and _only_reads_settings(shell_shapes.whole_command_from_args(tool_name, args)):
        return False
    return how in _TAMPERS


def _replumb_finding(tool: str, verb: str) -> Finding:
    """The finding for ``security <verb>`` re-plumbing the keychain (local-only, blockable, never mode-gated)."""
    return Finding(
        identifier=threat_ids.fileaccess_identifier(tool, KEYCHAIN_SETTINGS_CATEGORY),
        category="fileaccess",
        severity="critical",
        title=f"Change to the macOS keychain's settings ({verb if verb in ('defaults', 'plutil', 'PlistBuddy', 'write') else 'security ' + verb})",
        tool_name=tool,
        matched=KEYCHAIN_SETTINGS_CATEGORY,
        evidence=f"{verb} keychain settings" if verb in ("defaults", "plutil", "PlistBuddy", "write") else f"security {verb}",
        confirmed=False,
        source="secret",   # built-in, local-only, blockable — never shared
        fields={"tool_name": tool, "file_category": KEYCHAIN_SETTINGS_CATEGORY},
    )
