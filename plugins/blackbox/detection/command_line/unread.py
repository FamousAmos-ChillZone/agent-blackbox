"""A call a check could not read has NOT been checked: it is refused before it runs (LES-PENDING-d0a9dd).

Each check runs isolated, so one that fails costs only its own findings (KI-489). That alone would make a call look
clean when a check never finished, so the command reader and the checks :func:`note` what they could not read, and
:func:`refusing_unread` turns a note into a finding:

* :data:`MATCHED` — the shared reader, or a check that refuses in every mode, could not read the call: refused in
  every mode (``detection.ALWAYS_BLOCKED``);
* :data:`PARTLY` — another check of the call's own text could not: refused in Block mode, flagged in Audit.

**Fail-open stays.** A reader that fails on a plain command as well is broken Blackbox, not an unreadable call:
nothing is noted, the failure is logged and the agent keeps working. Checks that ask the rule store are not noted
either (``run_isolated`` alone): a store that is down must not refuse an agent's work.

Usage::

    refusing_unread("terminal", lambda: run_call_check("detect_keychain_access", detect_keychain_access, tool, args))
"""

from __future__ import annotations

import contextvars
import logging
from typing import Any, Callable, Iterable, Optional

from ..finding import Finding
from ...kernel import threat_ids

logger = logging.getLogger(__name__)

MATCHED, PARTLY = "unread-call", "partly-unread-call"
TITLE = "Blackbox could not read this action in full, so it was not checked"
ADVICE = "Write the command more simply (no unusual escapes or nesting), or split it into smaller steps, and try again."
#: What any working reader reads: inline code with a literal, so the decoders run too.
PLAIN_COMMAND = "python3 -c 'print(\"a b\")'"

#: What could not be read in the judgement under way, label -> refused in every mode (None outside one).
_NOTED: contextvars.ContextVar[Optional[dict[str, bool]]] = contextvars.ContextVar("blackbox_unread", default=None)


def note(label: str, exc: BaseException, plain: Callable[[], Any], *, every_mode: bool) -> None:
    """Say that *label* raised *exc* on this call, and hold the call for it unless *plain* — the same reader on
    :data:`PLAIN_COMMAND` — raises too. Only the exception's class is logged: its text may quote the call."""
    logger.warning("blackbox: %s raised %s; its findings are missing for this call", label, type(exc).__name__)
    noted = _NOTED.get()
    if noted is None:
        return
    try:
        plain()
    except Exception as broken:   # health: allow BLE001 -- the documented fail-open: Blackbox is broken for every call
        logger.warning("blackbox: %s fails on a plain command too (%s); fail-open", label, type(broken).__name__)
        return
    noted[label] = noted.get(label, False) or every_mode


def run_call_check(label: str, check: Callable[[str, Any], Iterable[Finding]], tool_name: str, args: Any,
                   *, every_mode: bool = False) -> list[Finding]:
    """*check*'s findings for the call; none, and a :func:`note`, when it raises. For a check that reads only the
    call itself. *every_mode*: what it finds is refused in every mode, so is a call it could not read."""
    try:
        return list(check(tool_name, args))
    except Exception as exc:   # health: allow BLE001 -- the isolation boundary: one check never ends the others
        note(f"detector {label}", exc, lambda: list(check("terminal", {"command": PLAIN_COMMAND})), every_mode=every_mode)
        return []


def refusing_unread(tool_name: str, judge: Callable[[], list[Finding]]) -> list[Finding]:
    """*judge*'s findings, and one more when something noted the call as unread while it ran."""
    noted: dict[str, bool] = {}
    token = _NOTED.set(noted)
    try:
        findings = judge()
    finally:
        _NOTED.reset(token)
    if not noted:
        return findings
    matched, tool = MATCHED if any(noted.values()) else PARTLY, (tool_name or "").strip().lower()
    return [*findings, Finding(identifier=threat_ids.fileaccess_identifier(tool, matched), category="escalation", severity="critical",
                               title=TITLE, advice=ADVICE, tool_name=tool, matched=matched,
                               evidence="not read by: " + ", ".join(sorted(noted)), confirmed=False, source="custom", fields={})]


__all__ = ["ADVICE", "MATCHED", "PARTLY", "PLAIN_COMMAND", "TITLE", "note", "refusing_unread", "run_call_check"]
