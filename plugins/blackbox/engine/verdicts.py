"""Today's guard and audit answers as the public records: a ``ToolCallVerdict`` as a ``Verdict``, a
finding row (``Finding.to_dict()`` or an audit row) as a ``Finding``.

Usage::

    to_verdict(guard.tool_call_verdict(...))   # -> models.Verdict
    to_finding(row)                            # -> models.Finding

Nothing is dropped for being unknown: a severity the contract does not name is "info" and a source it
does not name is the tier "community" (as ``detection.finding`` reads an unknown tier). ``matched``,
``evidence`` and ``fields`` reach an application only redacted and size-capped as the audit log writes them
(``audit.sanitize_text``): the same text today's ``/api/guard/verdict`` gives an agent's runtime about its own call,
never a secret's raw shape.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime
from typing import Mapping, Optional

from . import models
from .models.records import SEVERITIES, TIERS

#: The guard's decision words, and what each is in the contract (``""``: nothing was found).
_DECISIONS = {"": ("allow", False), "flag": ("flag", False), "flag (local override)": ("flag", True),
              "block": ("block", False)}
#: ``detection.Finding.source`` "public" is the verified graph.
_TIER_OF_SOURCE = {"public": "verified"}


#: The longest matched value and evidence line kept, and the most detector extras.
MAX_MATCHED, MAX_EVIDENCE, MAX_FIELDS, MAX_FIELD = 512, 2000, 32, 300


def _at(value: object) -> Optional[float]:
    """A row's time (epoch seconds, or an ISO-8601 text) as unix seconds; None when it has none or can not be read."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
        return float(value)
    try:
        return datetime.fromisoformat(str(value)).timestamp() if value else None
    except ValueError:
        return None


def _extras(value: object) -> dict[str, str]:
    from .. import audit
    if not isinstance(value, Mapping):
        return {}
    plain = [(str(name), item) for name, item in value.items() if isinstance(item, (str, int, float, bool))]
    return {audit.sanitize_text(name, 64): audit.sanitize_text(str(item), MAX_FIELD) for name, item in plain[:MAX_FIELDS]}


#: The context word of a finding met in the person's own prompt (``constants.INJECTION_CONTEXTS``).
PERSONS_PROMPT = "in-user-prompt"


def _found_in(row: Mapping[str, object]) -> str:
    """Where an injection was met: the audit row's ``found_in``, else (a live verdict's finding) its ``fields.context``
    — a closed word either way."""
    from ..kernel import constants
    fields = row.get("fields") if isinstance(row.get("fields"), Mapping) else {}
    found = str(row.get("found_in") or fields.get("context") or "")
    return found if found in constants.INJECTION_CONTEXTS else ""


def agent_view(finding: models.Finding) -> models.Finding:
    """*finding* as any caller but the owner may see it: no rule id (S6: it would map the rules to probe), and — for a
    finding met in the person's own prompt — no ``evidence``, no ``matched`` and of its ``fields`` only the context
    word: those hold up to 200 characters of the person's conversation (Leah's review of DEC-290, item 5)."""
    if finding.found_in != PERSONS_PROMPT:
        return dataclasses.replace(finding, rule="")
    return dataclasses.replace(finding, rule="", evidence="", matched="", fields={"context": PERSONS_PROMPT})


def _rank(value: object) -> int:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def to_finding(row: Mapping[str, object], *, blocking: bool = False) -> models.Finding:
    """The public record of one finding row (*blocking*: in a verdict, this finding blocks the call)."""
    from .. import audit
    severity = str(row.get("severity") or "")
    tier = _TIER_OF_SOURCE.get(str(row.get("source") or ""), str(row.get("source") or ""))
    kind = row.get("kind")
    return models.Finding(
        id=str(row.get("identifier") or ""), category=str(row.get("category") or ""),
        severity=severity if severity in SEVERITIES else "info", title=str(row.get("title") or ""),
        tier=tier if tier in TIERS else "community", confirmed=bool(row.get("confirmed", False)),
        tool=str(row.get("tool_name") or ""), kind=str(kind) if kind else None, rule=str(row.get("rule_subject") or ""),
        advice=str(row.get("advice") or ""), at=_at(row.get("ts") or row.get("time") or row.get("timestamp")),
        agent=str(row.get("framework") or row.get("agent") or ""), project=str(row.get("workspace") or ""),
        matched=audit.sanitize_text(str(row.get("matched") or ""), MAX_MATCHED),
        evidence=audit.sanitize_text(str(row.get("evidence") or ""), MAX_EVIDENCE),
        fields=_extras(row.get("fields")), key=str(row.get("display_key") or ""), blocking=blocking,
        rank=_rank(row.get("display_rank")), event=str(row.get("event") or "")[:64],
        decision=str(row.get("decision") or "")[:32], found_in=_found_in(row),
        session=str(row.get("session_id") or "")[:200], folder=str(row.get("folder") or "")[:4096],
        after_install=row.get("after_install") is True)


def to_verdict(verdict: Mapping[str, object]) -> models.Verdict:
    """The public record of a guard verdict. A decision word the contract does not know is a block: a verdict
    nobody can read is not one to let a call through on (Sara's review)."""
    decision, overridden = _DECISIONS.get(str(verdict.get("decision") or ""), ("block", False))
    blocked = {str(ident) for ident in verdict.get("blocked") or ()}
    findings = tuple(to_finding(row, blocking=str(row.get("identifier") or "") in blocked)
                     for row in verdict.get("findings") or () if isinstance(row, Mapping))
    return models.Verdict(decision=decision, checked=True, reason=findings[0].title if findings else "",
                          message=str(verdict.get("message") or ""), findings=findings, overridden=overridden)


__all__ = ["MAX_EVIDENCE", "MAX_FIELD", "MAX_FIELDS", "MAX_MATCHED", "PERSONS_PROMPT", "agent_view", "to_finding", "to_verdict"]
