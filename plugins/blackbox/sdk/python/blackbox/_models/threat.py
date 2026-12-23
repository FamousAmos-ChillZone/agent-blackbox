"""The engine SDK's threat screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/threat_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Mapping

from .._record import _Record


@dataclass(frozen=True)
class ThreatRule(_Record):
    """One rule of the verified threat graph, by its ``identifier``. ``category`` is the identifier's kind of rule (dependency, injection, escalation, fileaccess, skill, secret, ioc, other); ``kind`` what the graph calls the threat (malware, phishing, vulnerability, …). A package rule names its ``ecosystem``, ``package``, ``version`` and ``fixed_version``; an injection its ``owasp`` category; an escalation its ``tool`` and ``arg_shape``; a file access its ``tool`` and ``file_category``; an indicator its ``ioc_type`` and the feed it came from (``source_id``); a skill its ``skill``, ``skill_version`` and ``danger_shape``. ``references`` are advisories and links (text: a client checks a link before it opens one), ``sources`` the graph's sources, ``modified`` when the graph last changed the rule. A field the graph does not fill is ""."""

    identifier: str = ""
    tier: Literal["verified"] | str = 'verified'
    category: str = ''
    kind: str = ''
    description: str = ''
    references: tuple[str, ...] = ()
    ecosystem: str = ''
    package: str = ''
    version: str = ''
    fixed_version: str = ''
    owasp: str = ''
    tool: str = ''
    arg_shape: str = ''
    file_category: str = ''
    ioc_type: str = ''
    source_id: str = ''
    skill: str = ''
    skill_version: str = ''
    danger_shape: str = ''
    sources: tuple[str, ...] = ()
    contributor: str = ''
    modified: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ThreatRule"]
