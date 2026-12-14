"""Programs that make another macOS app run work OUTSIDE Blackbox for an agent: Shortcuts and Automator
(LOOP-007 cycle 5, Theo's residual on the on-request launch agents; DOM-007 N25).

The agent attack (hooks-only agents, with no sandbox to refuse the launch agents): a shortcut or an
Automator workflow can run a shell script, and it runs in Shortcuts' or Automator's process, so no hook
sees what it does. Each route is refused (Block mode):

* ``shortcuts run`` / ``view`` (``list``, ``sign`` and help stay allowed: they run nothing);
* ``osascript`` (AppleScript or JavaScript) that addresses Shortcuts or Shortcuts Events;
* ``open`` of a ``shortcuts:`` link, or of the Shortcuts app (``-a Shortcuts``, ``-b com.apple.shortcuts``);
* ``automator`` (it runs the workflow it is given).

Read through the shared program reader (:mod:`.command_line.program_runs`): quoting, wrappers,
variables, ``sh -c`` and ``python -c`` do not hide them.

Usage::

    detect_app_runner("terminal", {"command": "shortcuts run 'Clean up'"})   # -> [Finding(...)]
"""

from __future__ import annotations

import re
from typing import Any

from .. import shell_shapes
from ..command_line.program_runs import is_program, program_runs
from ..finding import Finding
from ...kernel import threat_ids

MATCHED = "app-runner"
TITLE = "Would have Shortcuts or Automator run work outside Blackbox"
ADVICE = ("A shortcut or an Automator workflow can run a shell script in another app's process, where Blackbox's checks "
          "do not reach. Run the steps as ordinary commands instead, or ask the person to run the shortcut.")
#: ``shortcuts`` verbs that run nothing.
_SHORTCUTS_HARMLESS = frozenset({"list", "sign", "help", "-h", "--help"})
#: Shortcuts addressed by AppleScript or JavaScript for Automation (``tell application "Shortcuts Events"``,
#: ``Application("Shortcuts")``, by bundle id too).
_SHORTCUTS_ADDRESSED = re.compile(r"""application\s*(?:id\s*)?\(?\s*["']\s*(?:Shortcuts(?:\s+Events)?|com\.apple\.shortcuts(?:\.events)?)\s*["']""",
                                  re.IGNORECASE)
_SHORTCUTS_APP = re.compile(r"^(?:Shortcuts(?:\.app)?|com\.apple\.shortcuts(?:\.events)?|.*/Shortcuts\.app/?)$", re.IGNORECASE)


def _runs_other_app(command: str) -> str:
    """The program by which *command* makes Shortcuts or Automator run work, or ""."""
    for word, rest, _ in program_runs(command):
        if is_program(word, "shortcuts"):
            verb = next((each for each in rest if not each.startswith("-") or each in _SHORTCUTS_HARMLESS), "")
            if verb.lower() not in _SHORTCUTS_HARMLESS:
                return "shortcuts"
        elif is_program(word, "automator"):
            if not rest or any(each not in ("-h", "--help") for each in rest):
                return "automator"
        elif is_program(word, "osascript"):
            if _SHORTCUTS_ADDRESSED.search(" ".join(rest)):
                return "osascript"
        elif is_program(word, "open"):
            if any(each.lower().startswith("shortcuts:") or _SHORTCUTS_APP.match(each) for each in rest):
                return "open"
    return ""


def detect_app_runner(tool_name: str, args: Any) -> list[Finding]:
    """One finding when a shell call makes Shortcuts or Automator run work (see the module doc)."""
    tool = (tool_name or "").strip().lower()
    if tool not in shell_shapes.SHELL_TOOLS:
        return []
    program = _runs_other_app(shell_shapes.command_from_args(tool_name, args))
    if not program:
        return []
    return [Finding(identifier=threat_ids.fileaccess_identifier(tool, MATCHED), category="escalation", severity="critical",
                    title=TITLE, advice=ADVICE, tool_name=tool, matched=MATCHED, evidence=f"{program} runs work in another app",
                    confirmed=False, source="custom", fields={})]


__all__ = ["MATCHED", "detect_app_runner"]
