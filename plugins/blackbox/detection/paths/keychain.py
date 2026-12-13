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

import re
from typing import Any, Iterator

from .. import shell_shapes
from ..finding import Finding
from ...kernel import threat_ids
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
#: Words after which the next word is a command being run (not an argument).
_COMMAND_POSITION = frozenset({";", "&&", "||", "|", "&", "sudo", "exec", "command", "nohup", "time", "env"})
#: ``NAME=`` before a command (``K=$(security …)`` after the substitution is opened up).
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
#: Where macOS keeps keychains: the user's (login.keychain-db and the local-items folder)
#: and the system's. Checked on macOS 15.2: every file under ~/Library/Keychains matches.
KEYCHAIN_PLACES = ("~/Library/Keychains/*", "/Library/Keychains/*")


def _security_runs(command: str) -> Iterator[tuple[str, list[str]]]:
    """Each ``security <verb> <options…>`` that *command* RUNS (``echo security …`` only mentions it)."""
    words = command.replace(";", " ; ").replace("$(", " ").replace("`", " ").split()
    for index, word in enumerate(words):
        if word.rsplit("/", 1)[-1] != "security" or index + 1 >= len(words):
            continue
        before = words[index - 1] if index else ";"
        if before not in _COMMAND_POSITION and not _ASSIGNMENT.match(before):
            continue
        yield words[index + 1], words[index + 2:]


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
        if verb in _KEYCHAIN_REPLUMB_VERBS or (verb in _KEYCHAIN_SETTERS and "s" in _short_flags(options)):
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


def _replumb_finding(tool: str, verb: str) -> Finding:
    """The finding for ``security <verb>`` re-plumbing the keychain (local-only, blockable, never mode-gated)."""
    return Finding(
        identifier=threat_ids.fileaccess_identifier(tool, KEYCHAIN_SETTINGS_CATEGORY),
        category="fileaccess",
        severity="critical",
        title=f"Change to the macOS keychain's settings (security {verb})",
        tool_name=tool,
        matched=KEYCHAIN_SETTINGS_CATEGORY,
        evidence=f"security {verb}",
        confirmed=False,
        source="secret",   # built-in, local-only, blockable — never shared
        fields={"tool_name": tool, "file_category": KEYCHAIN_SETTINGS_CATEGORY},
    )
