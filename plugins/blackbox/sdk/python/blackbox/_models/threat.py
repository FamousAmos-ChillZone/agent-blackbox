"""The engine SDK's threat screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/threat_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class ThreatStatus(_Record):
    """The local copy of the threat graph: how current it is and how many rules it holds."""

    state: str = ""
    verified_rules: int = 0
    community_rules: int = 0
    last_sync: Optional[float] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ThreatMatch(_Record):
    """What the threat graph says about one value (a domain, an address, a package)."""

    value: str = ""
    found: bool = False
    tier: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    title: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CommunityStanding(_Record):
    """What the community tier says of one identifier: its ``stage`` (Blackbox's closed word: how far the reports went) and ``stage_reason``, its ``enforcement`` (community rules only flag), how many ``reporters`` it has, and when THIS node first and last saw a report (``first_seen``, ``last_seen``: epoch seconds; None when unknown). The words come from reports other people sent: control characters are stripped and each is capped."""

    stage: str = ''
    stage_reason: str = ''
    enforcement: str = ''
    reporters: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ThreatRule(_Record):
    """One rule of the threat graph, by its ``identifier``: a ``verified`` rule, or a ``community`` one when only the community tier lists it. ``name`` and ``severity`` are the graph's; ``advisory_id`` an advisory it names. ``community`` is what the community tier says of the same identifier (None when it does not list it). ``category`` is the identifier's kind of rule (dependency, injection, escalation, fileaccess, skill, secret, ioc, other); ``kind`` what the graph calls the threat (malware, phishing, vulnerability, …). A package rule names its ``ecosystem``, ``package``, ``version`` and ``fixed_version``; an injection its ``owasp`` category; an escalation its ``tool`` and ``arg_shape``; a file access its ``tool`` and ``file_category``; an indicator its ``ioc_type`` and the feed it came from (``source_id``); a skill its ``skill``, ``skill_version`` and ``danger_shape``. ``references`` are advisories and links (text: a client checks a link before it opens one), ``sources`` the graph's sources, ``modified`` when the graph last changed the rule. A field the graph does not fill is ""."""

    _NESTED: ClassVar[dict[str, type]] = {"community": CommunityStanding}

    identifier: str = ""
    tier: str = 'verified'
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
    name: str = ''
    severity: str = ''
    advisory_id: str = ''
    community: Optional[CommunityStanding] = None
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["CommunityStanding", "ThreatMatch", "ThreatRule", "ThreatStatus"]
