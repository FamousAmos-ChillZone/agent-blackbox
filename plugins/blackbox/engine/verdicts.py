"""Today's guard and audit answers as the public records: a ``ToolCallVerdict`` as a ``Verdict``, a
finding row (``Finding.to_dict()`` or an audit row) as a ``Finding``.

Usage::

    to_verdict(guard.tool_call_verdict(...))   # -> models.Verdict
    to_finding(row)                            # -> models.Finding

Nothing is dropped for being unknown: a severity the contract does not name is "info" and a source it
does not name is the tier "community" (as ``detection.finding`` reads an unknown tier). What a record
leaves out on purpose — ``evidence``, ``fields``, ``matched`` — never reaches an application.
"""

from __future__ import annotations

from typing import Mapping

from . import models
from .models.records import SEVERITIES, TIERS

#: The guard's decision words, and what each is in the contract (``""``: nothing was found).
_DECISIONS = {"": ("allow", False), "flag": ("flag", False), "flag (local override)": ("flag", True),
              "block": ("block", False)}
#: ``detection.Finding.source`` "public" is the verified graph.
_TIER_OF_SOURCE = {"public": "verified"}


def to_finding(row: Mapping[str, object]) -> models.Finding:
    """The public record of one finding row."""
    severity = str(row.get("severity") or "")
    tier = _TIER_OF_SOURCE.get(str(row.get("source") or ""), str(row.get("source") or ""))
    kind = row.get("kind")
    return models.Finding(
        id=str(row.get("identifier") or ""), category=str(row.get("category") or ""),
        severity=severity if severity in SEVERITIES else "info", title=str(row.get("title") or ""),
        tier=tier if tier in TIERS else "community", confirmed=bool(row.get("confirmed", False)),
        tool=str(row.get("tool_name") or ""), kind=str(kind) if kind else None, rule=str(row.get("rule_subject") or ""),
        advice=str(row.get("advice") or ""))


def to_verdict(verdict: Mapping[str, object]) -> models.Verdict:
    """The public record of a guard verdict. A decision word the contract does not know is a block: a verdict
    nobody can read is not one to let a call through on (Sara's review)."""
    decision, overridden = _DECISIONS.get(str(verdict.get("decision") or ""), ("block", False))
    findings = tuple(to_finding(row) for row in verdict.get("findings") or () if isinstance(row, Mapping))
    return models.Verdict(decision=decision, checked=True, reason=findings[0].title if findings else "",
                          message=str(verdict.get("message") or ""), findings=findings, overridden=overridden)


__all__ = ["to_finding", "to_verdict"]
