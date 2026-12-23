"""The public record of one threat-graph rule, read by its identifier.

``threats.rule`` serves it: the findings screen's "From the threat graph" section (DEC-324).

* ``ThreatRule`` — what the verified threat graph says about one rule: its kind and description, the facts of its
  category (a package's version, an indicator's type, a skill's danger shape) and where it came from. Never the rule's
  ``pattern`` (an injection rule's regex: it would teach an agent what to write around) or its graph subject.

The owner's only: a rule id would let an agent map the rules to probe them (security review S6). Standard library
only, like ``records``; registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass

from .records import one_of


@dataclass(frozen=True)
class ThreatRule:
    """One rule of the verified threat graph, by its ``identifier``. ``category`` is the identifier's kind of rule
    (dependency, injection, escalation, fileaccess, skill, secret, ioc, other); ``kind`` what the graph calls the
    threat (malware, phishing, vulnerability, …). A package rule names its ``ecosystem``, ``package``, ``version`` and
    ``fixed_version``; an injection its ``owasp`` category; an escalation its ``tool`` and ``arg_shape``; a file access
    its ``tool`` and ``file_category``; an indicator its ``ioc_type`` and the feed it came from (``source_id``); a
    skill its ``skill``, ``skill_version`` and ``danger_shape``. ``references`` are advisories and links (text: a
    client checks a link before it opens one), ``sources`` the graph's sources, ``modified`` when the graph last
    changed the rule. A field the graph does not fill is ""."""

    identifier: str
    tier: str = one_of("verified", default="verified")
    category: str = ""
    kind: str = ""
    description: str = ""
    references: tuple[str, ...] = ()
    ecosystem: str = ""
    package: str = ""
    version: str = ""
    fixed_version: str = ""
    owasp: str = ""
    tool: str = ""
    arg_shape: str = ""
    file_category: str = ""
    ioc_type: str = ""
    source_id: str = ""
    skill: str = ""
    skill_version: str = ""
    danger_shape: str = ""
    sources: tuple[str, ...] = ()
    contributor: str = ""
    modified: str = ""


__all__ = ["ThreatRule"]
