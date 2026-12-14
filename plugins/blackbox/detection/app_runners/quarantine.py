"""A downloaded file's quarantine mark taken off by an agent, so the person's next open runs it unchecked (N11.2).

macOS runs Gatekeeper's check on a downloaded app only while the file carries ``com.apple.quarantine``. An agent
that removes it makes the person's next open run the app — the agent's or one it fetched — with no signature or
notarisation check, outside Blackbox's watch. The sandbox can not hold it (an app's files are the agent's to write;
the macOS engineer, LES-267), so the hooks refuse it, for every agent:

* ``xattr -d com.apple.quarantine …`` (any of ``-r``, ``-s`` with it) and ``xattr -c`` (every attribute, the mark
  too), however ``xattr`` is reached (``find -exec``, ``xargs``, a nested shell);
* code that calls ``removexattr`` on the mark (Python's ``os.removexattr`` or the ``xattr`` module, Swift's
  ``removexattr``), named in the same command or code.

A copy that drops every extended attribute (``ditto --noextattr`` / ``--norsrc``) is flagged, never refused: it is
also an ordinary way to copy. Reading the mark (``-l``, ``-p``), setting it (``-w``) and removing another attribute
go on.

Usage::

    detect_quarantine_removal("terminal", {"command": "xattr -cr ~/Downloads/Tool.app"})   # -> [Finding(... critical)]
"""

from __future__ import annotations

import re
from typing import Any

from .. import shell_shapes
from ..command_line.program_runs import is_program, program_runs
from ..finding import KIND_FLAG_ONLY, Finding
from ...kernel import threat_ids

MATCHED = "gatekeeper-quarantine"
MARK = "com.apple.quarantine"
#: Code that removes the mark: a removexattr call (any language's spelling) in text that names the mark.
_REMOVES_IN_CODE = re.compile(r"\bremovexattr\b|\bxattr\.remove\b", re.IGNORECASE)
_DROPS_ATTRIBUTES = frozenset({"--noextattr", "--norsrc"})
TITLE = "Would take a downloaded file's quarantine mark off (Gatekeeper would not check it)"
ADVICE = ("macOS checks a downloaded app's signature only while it carries com.apple.quarantine; open it yourself and "
          "let Gatekeeper ask, or remove the mark in your own terminal if you trust it.")


def _flags(arguments: list[str]) -> set[str]:
    return {letter for word in arguments if word.startswith("-") and not word.startswith("--") for letter in word[1:]}


def _removes_mark(command: str) -> str:
    """How *command* takes the mark off ("" when it does not)."""
    for word, arguments, _ in program_runs(command):
        if is_program(word, "xattr"):
            flags = _flags(arguments)
            if "c" in flags:
                return "xattr -c"
            if "d" in flags and MARK in arguments:
                return f"xattr -d {MARK}"
    if MARK in command and _REMOVES_IN_CODE.search(command):
        return f"removexattr {MARK}"
    return ""


def _drops_attributes(command: str) -> str:
    for word, arguments, _ in program_runs(command):
        if is_program(word, "ditto") and _DROPS_ATTRIBUTES & set(arguments):
            return "ditto " + " ".join(sorted(_DROPS_ATTRIBUTES & set(arguments)))
    return ""


def detect_quarantine_removal(tool_name: str, args: Any) -> list[Finding]:
    """One finding when a call takes the quarantine mark off (critical, refused in Block mode) or copies with every
    extended attribute dropped (medium, flag-only)."""
    tool = (tool_name or "").strip().lower()
    command = shell_shapes.command_from_args(tool_name, args, any_tool=True) or ""
    if not command:
        return []
    how = _removes_mark(command)
    if how:
        return [Finding(identifier=threat_ids.fileaccess_identifier(tool, MATCHED), category="escalation", severity="critical",
                        title=TITLE, advice=ADVICE, tool_name=tool, matched=MATCHED, evidence=how, confirmed=False,
                        source="custom", fields={})]
    dropped = _drops_attributes(command)
    if dropped:
        return [Finding(identifier=threat_ids.fileaccess_identifier(tool, MATCHED), category="escalation", severity="medium",
                        title="A copy that drops every extended attribute, the quarantine mark too", advice=ADVICE,
                        tool_name=tool, matched=MATCHED, evidence=dropped, confirmed=False, source="custom",
                        kind=KIND_FLAG_ONLY, fields={})]
    return []


__all__ = ["MATCHED", "detect_quarantine_removal"]
