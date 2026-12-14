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

The same way round, a developer token: ``~/.git-credentials`` and ``gh``'s token are refused to an agent's
read (``kernel.protected_defaults.DEV_CREDENTIALS``), and git and gh read them themselves, so the verbs that
PRINT one are refused too — ``git credential fill|approve``, the store and cache helpers' ``get``, ``gh auth
token``, ``gh auth status -t|--show-token`` (Theo's review of 0b8192e6fd). Never mode-gated.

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
import os
import re
import shlex
from typing import Any, Iterator

from .. import shell_shapes
from ..command_line.program_runs import is_program, program_runs
from ..finding import Finding
from ...kernel import threat_ids
from ...kernel.protected_defaults import KEYCHAIN_SETTINGS_DOMAIN, KEYCHAIN_SETTINGS_FILE, KEYCHAINS_FOLDER, SHELL_HISTORY
from .protected.matching import _folder_holds, _protected_path_match
from .protected.reading import _accesses
import itertools

#: The file category these findings carry (a closed name, never a path).
KEYCHAIN_CATEGORY = "macos-keychain"
#: Re-plumbing the keychain: its own category, so Trader Shield's claim on ``*:macos-keychain`` (its
#: mode gate) never reaches it.
KEYCHAIN_SETTINGS_CATEGORY = "macos-keychain-settings"
#: The person's keychain files changed (deleted, moved, replaced, linked): never mode-gated by Trader Shield either.
KEYCHAIN_FILES_CATEGORY = "macos-keychain-files"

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
#: How a call changes a guarded place (``guard_settings.tampering``) that counts here: not "long" or "page",
#: which belong to Blackbox's own protection.
_TAMPERS = frozenset({"write", "code", "command"})
#: ``defaults`` verbs that change a domain, and ``plutil`` verbs that change a file.
_DEFAULTS_CHANGES = frozenset({"write", "import", "delete", "rename"})
_PLUTIL_CHANGES = frozenset({"-replace", "-insert", "-remove", "-convert", "-create", "-append"})
#: Where macOS keeps keychains: the user's (login.keychain-db and the local-items folder)
#: and the system's. Checked on macOS 15.2: every file under ~/Library/Keychains matches.
KEYCHAIN_PLACES = ("~/Library/Keychains/*", "/Library/Keychains/*")


def _security_runs(command: str) -> Iterator[tuple[str, list[str]]]:
    """Each ``security <verb> <options…>`` that *command* runs (:func:`_program_runs`). ``security``'s own
    options before the verb are skipped; ``-i`` (verbs read from its input, which no hook can see), or
    ``xargs security`` with no verb on the line, yields the verb ``-i``."""
    for word, arguments, by_xargs in program_runs(command):
        if not is_program(word, "security"):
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
    for word, rest, _ in program_runs(command):
        named = [each for each in rest if _is_settings(each)]
        if is_program(word, "defaults"):
            plain = [each for at, each in enumerate(rest)
                     if not each.startswith("-") and not (at and rest[at - 1] == "-host")]   # ``-host NAME``
            if plain and plain[0] in _DEFAULTS_CHANGES and len(plain) > 1 and _is_settings(plain[1]):
                return "defaults"
        elif is_program(word, "plutil") and named and any(each in _PLUTIL_CHANGES for each in rest):
            return "plutil"
        elif is_program(word, "plistbuddy") and named:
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


#: ``git credential <verb>`` verbs that print or hand over a stored token. Every credential helper — git's
#: ``credential-<name>`` subcommand or its ``git-credential-<name>`` program, osxkeychain, manager, libsecret,
#: wincred, store, cache or the person's own — prints the stored password on ``get``: judged by that PATTERN,
#: never a list of helpers (review of 510163aa53).
_GIT_CREDENTIAL_PRINTS = frozenset({"fill", "approve"})
_HELPER_PREFIX = "credential-"
#: ``git``'s own options that take a value (``git -C dir credential fill``).
_GIT_VALUED = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"})
DEV_TOKEN_CATEGORY = "developer-tokens"


def _plain(arguments: list[str], valued: frozenset[str] = frozenset()) -> list[str]:
    """*arguments* without options (and the values of *valued* ones)."""
    kept, skip = [], False
    for word in arguments:
        if skip:
            skip = False
        elif word.startswith("-"):
            skip = word in valued
        else:
            kept.append(word)
    return kept


#: The person's shell history printed by a tool (Owen's review of d7848bb70a): the history files are refused by path
#: (``protected_defaults.SHELL_HISTORY``); these read them without naming one.
HISTORY_CATEGORY = "shell-history"
_HISTORY_TOOLS = {"atuin": frozenset({"history", "search", "stats"}), "mcfly": frozenset({"search", "dump"})}
_SHELLS = frozenset({"bash", "zsh", "sh", "ksh", "fish", "dash"})
_HISTFILE = ("$HISTFILE", "${HISTFILE}")
#: Programs that print or set their words, never read a file they name (``echo $HISTFILE`` shows the name only).
_PRINTS_ITS_WORDS = frozenset({"echo", "printf", "export", "set", "unset", "declare", "typeset", "local"})


#: ``HISTFILE=<path>`` anywhere in a command (an assignment, a prefix): judged against the listed history files.
_HISTFILE_SET = re.compile(r"""\bHISTFILE=(['"]?)([^'"\s;&|)]+)""")


def _names_listed_history(command: str) -> str:
    """The listed history file a ``HISTFILE=`` assignment in *command* points a shell at ("" when none does)."""
    home = os.path.expanduser("~")
    listed = [f"~/{name}" for name in SHELL_HISTORY]
    for match in _HISTFILE_SET.finditer(command):
        value = match.group(2).replace("${HOME}", "~").replace("$HOME", "~")
        value = "~" + value[len(home):] if value.startswith(home + "/") else value
        if any(fnmatch.fnmatch(value, place) for place in listed):
            return value
    return ""


def _prints_history(command: str) -> str:
    """The way *command* prints the person's shell history, or "": atuin's or mcfly's history verbs, an
    INTERACTIVE shell's ``history`` / ``fc -l`` (only an interactive shell loads the history), reading a history
    file into a shell's list (``fc -R``, ``history -r``: any shell, Owen on 3e150eb868), a ``HISTFILE=`` naming a
    listed history file, or any program given ``$HISTFILE``.

    What this can not see (stated): an interactive shell wrapped by another program (``script``, ``expect``,
    ``tmux send-keys``) that runs the builtins inside it; a history kept at a path no list names."""
    if (listed := _names_listed_history(command)):
        return f"HISTFILE={listed}"
    runs = list(program_runs(command))
    interactive = any(word.rsplit("/", 1)[-1] in _SHELLS and "i" in _short_flags(arguments) for word, arguments, _ in runs)
    for word, arguments, _ in runs:
        name = word.rsplit("/", 1)[-1].lower()
        plain = _plain(arguments)
        if name in _HISTORY_TOOLS and plain[:1] and plain[0] in _HISTORY_TOOLS[name]:
            return f"{name} {plain[0]}"
        if (name == "fc" and "R" in _short_flags(arguments)) or (name == "history" and "r" in _short_flags(arguments)):
            return f"{name} -{'R' if name == 'fc' else 'r'}: a history file read into a shell"
        if interactive and (name == "history" or (name == "fc" and "l" in _short_flags(arguments))):
            return f"an interactive shell's {name}"
        if name not in _PRINTS_ITS_WORDS and any(marker in each for each in arguments for marker in _HISTFILE):
            return f"{name} $HISTFILE"
    return ""


def _prints_dev_token(command: str) -> str:
    """The token-printing verb *command* runs (``git credential fill``, ``gh auth token`` …), or ""."""
    for word, arguments, _ in program_runs(command):
        plain = _plain(arguments, _GIT_VALUED)
        name = word.rsplit("/", 1)[-1].lower()
        helper = name.removeprefix("git-") if name.startswith("git-" + _HELPER_PREFIX) else ""
        if is_program(word, "git") and plain[:1] == ["credential"] and plain[1:2] and plain[1] in _GIT_CREDENTIAL_PRINTS:
            return f"git credential {plain[1]}"
        if is_program(word, "git") and plain[:1] and plain[0].startswith(_HELPER_PREFIX):
            helper, plain = plain[0], plain[1:]
        if helper and "get" in plain:   # after any helper option with a value (--file <path> get)
            return f"git {helper} get"
        if is_program(word, "gh") and plain[:2] == ["auth", "token"]:
            return "gh auth token"
        if is_program(word, "gh") and plain[:2] == ["auth", "status"] and ({"--show-token"} & set(arguments) or "t" in _short_flags(arguments)):
            return "gh auth status --show-token"
    return ""


def detect_keychain_access(tool_name: str, args: Any) -> list[Finding]:
    """One finding when this call reads the macOS keychain, and one when it has git or gh print a developer
    token (see the module doc)."""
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
    if _changes_keychain_files(tool_name, args, command):   # an agent's delete, move, copy or link of a keychain file
        findings.append(_secret_finding(tool, KEYCHAIN_FILES_CATEGORY, "Change to the person's keychain files", "change keychain files"))
    if command and (verb := _prints_history(command)):
        findings.append(_secret_finding(tool, HISTORY_CATEGORY, f"Would print the person's shell history ({verb})", verb))
    if command and (verb := _prints_dev_token(command)):
        findings.append(_secret_finding(tool, DEV_TOKEN_CATEGORY, f"Would print a developer token ({verb})", verb))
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
    naming = [(word, rest) for word, rest, _ in program_runs(command) if any(_is_settings(each) for each in rest)]
    return bool(naming) and all(any(is_program(word, editor) for editor in ("defaults", "plutil", "plistbuddy")) for word, _ in naming) \
        and not _edits_settings(command)


def _tampers_settings(tool_name: str, args: Any, files: bool = False) -> bool:
    """Whether the call changes the keychain settings file — or with *files* the person's keychain files
    (``~/Library/Keychains``: deleted, moved out or onto, copied over, linked) — by any route the guard places
    judge: a file tool, inline code (``python3 -c "plistlib.dump(…, open(…, 'wb'))"``), a command, a script it
    runs (:data:`guard_places.CREDENTIALS` / ``KEYCHAINS``, read from the kernel definition)."""
    from . import guard_places, guard_settings   # lazy: guard_settings reads the path checks this module sits beside
    with guard_places.judging(guard_places.KEYCHAINS if files else guard_places.CREDENTIALS):
        how = guard_settings.tampering(tool_name, args)[1]
    if how == "command" and not files and _only_reads_settings(shell_shapes.whole_command_from_args(tool_name, args)):
        return False
    return how in _TAMPERS


#: A call in code that makes a link (Python, Node, Ruby…): one naming the keychains folder is refused, as ``ln`` is.
_LINK_CALL = re.compile(r"\b(?:symlink|symlinkSync|symlink_to|hardlink_to|link|linkSync|make_link)\s*\(", re.IGNORECASE)
#: A path written in a command or in code: from the home sign, a home variable or the root.
_PATH_WORD = re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/)[^\s'"`;|&()<>,]*""")


def _keychains_folder() -> str:
    return os.path.realpath(os.path.expanduser(KEYCHAINS_FOLDER))


def _real_place(word: str) -> str:
    home = os.path.expanduser("~")
    return os.path.realpath(os.path.expanduser(word.replace("${HOME}", home).replace("$HOME", home)))


def _in_keychains(path: str) -> bool:
    folder = _keychains_folder()
    return path == folder or path.startswith(folder + os.sep)


def _changes_keychain_files(tool_name: str, args: Any, command: str) -> bool:
    """Whether the call changes the person's keychain files: by any route the guard places judge
    (:func:`_tampers_settings`), through a link that leads there (each path word resolved to its real
    location and the call judged again with it), by making a link to the folder in code, or by
    ``security delete-keychain`` whatever its argument (Owen's review of d001e87bb1)."""
    if _tampers_settings(tool_name, args, files=True):
        return True
    if not command:
        return False
    if any(verb == "delete-keychain" for verb, _options in _security_runs(command)):
        return True
    words = set(_PATH_WORD.findall(command))
    # A link call whose text names the folder, its path computed at run time too (Owen on f0e8d16b0a: os.path.join(HOME,
    # 'Library', 'Keychains') names no path word): refused as ``ln`` is.
    if _LINK_CALL.search(command) and (any(_in_keychains(_real_place(word)) for word in words) or "keychains" in command.lower()):
        return True
    through = {word: _real_place(word) for word in words if _in_keychains(_real_place(word))
               and not _in_keychains(os.path.normpath(os.path.expanduser(word)))}
    if not through:
        return False
    resolved = command
    for word, real in sorted(through.items(), key=lambda item: -len(item[0])):
        resolved = resolved.replace(word, shlex.quote(real))
    return _tampers_settings(tool_name, {**args, "command": resolved} if isinstance(args, dict) else {"command": resolved}, files=True)


def _replumb_finding(tool: str, verb: str) -> Finding:
    """The finding for ``security <verb>`` re-plumbing the keychain (local-only, blockable, never mode-gated)."""
    editor = verb in ("defaults", "plutil", "PlistBuddy", "write")
    return _secret_finding(tool, KEYCHAIN_SETTINGS_CATEGORY,
                           f"Change to the macOS keychain's settings ({verb if editor else 'security ' + verb})",
                           f"{verb} keychain settings" if editor else f"security {verb}")


def _secret_finding(tool: str, category: str, title: str, evidence: str) -> Finding:
    """A built-in finding of *category*: local-only, blockable, never mode-gated, never shared."""
    return Finding(identifier=threat_ids.fileaccess_identifier(tool, category), category="fileaccess", severity="critical",
                   title=title, tool_name=tool, matched=category, evidence=evidence, confirmed=False, source="secret",
                   fields={"tool_name": tool, "file_category": category})
