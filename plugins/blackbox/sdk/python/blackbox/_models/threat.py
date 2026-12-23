"""The engine SDK's threat screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/threat_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class TierProgress(_Record):
    """One tier's sync progress: how many rules it holds (``count``), its ``state`` (Blackbox's word, such as ``ready``, ``syncing``, ``empty``, ``unreachable``, ``not-subscribed``, ``paused``) and the ``label`` a page shows for it."""

    count: int = 0  #: How many rules this tier of the threat graph holds on this machine right now.
    state: str = ''  #: Where the tier's sync stands: verified tier ready, syncing, incomplete, empty, unreachable or not-subscribed; community tier ready, paused or not-configured.
    label: str = ''  #: The few words a page shows for this tier's progress.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class GraphSyncProgress(_Record):
    """Each tier's sync progress: the verified graph (``public``) and the community's reports (``community``, live on its own: a pulse can change it with no verified sync at all)."""

    _NESTED: ClassVar[dict[str, type]] = {"public": TierProgress, "community": TierProgress}

    public: Optional[TierProgress] = None  #: The verified threat graph's sync progress; null when it could not be read.
    community: Optional[TierProgress] = None  #: The community reports' sync progress, which can change without any verified sync; null when unread.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class LookupSource(_Record):
    """Where a verified check's answer comes from right now (the dashboard's verified-sync meter): ``state`` — ``live`` (the store answers), ``loading`` (it answers, but its first download is not complete), ``partial`` (it answers, but some verified assets are not believed: checks flag, clear nothing), ``fallback`` (the store is down and the opt-in local index answers), ``paused`` (the store is down and nothing answers), ``not-live`` (no store yet) or ``unknown`` (the node is not answering); ``label`` the few words beside the mark, ``text`` the sentence."""

    state: Literal["live", "loading", "partial", "fallback", "paused", "not-live", "unknown"] | str = 'unknown'  #: Where verified checks get their answer: live store, loading, partial, local fallback, paused, not-live or unknown.
    label: str = ''  #: The few words shown beside the verified-sync mark.
    text: str = ''  #: One sentence saying where verified checks get their answer right now.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ThreatStatus(_Record):
    """The local copy of the threat graph: how current it is and how many rules it holds. The owner also reads the verified-sync meter (null for anyone else: it says what this machine holds): assets the node downloaded (``downloaded_assets``, with ``downloaded_triples``), turned into rules (``compiled_assets``), the graph's size (``graph_assets``: None while the node has not said it), ``percent_downloaded``, the sync's step as a sentence (``phase_text``, "" when there is nothing to say) and where verified answers come from (``lookups``), each tier's progress (``sync_progress``) and ``community_version`` (it moves when the community tier changes: a page reloads its community view on it). A number nobody could read is None, never 0."""

    _NESTED: ClassVar[dict[str, type]] = {"lookups": LookupSource, "sync_progress": GraphSyncProgress}

    state: Literal["synced", "syncing", "behind", "unavailable", "unknown"] | str = ""  #: How current the local threat graph is: synced (last sync finished), syncing, behind, unavailable or unknown.
    verified_rules: int = 0  #: How many verified-graph rules this machine holds (a count).
    community_rules: int = 0  #: How many community-graph rules this machine holds (a count).
    last_sync: Optional[float] = None  #: When the last finished sync ended, in seconds since 1970; null when no sync has finished.
    downloaded_assets: Optional[int] = None  #: Owner only: how many graph assets the local node has downloaded; null when it could not be read.
    compiled_assets: Optional[int] = None  #: Owner only: how many downloaded assets were turned into rules; null when it could not be read.
    graph_assets: Optional[int] = None  #: Owner only: how many assets the verified graph holds in all; null while the node has not said.
    downloaded_triples: Optional[int] = None  #: Owner only: how many graph statements (triples) the local node has downloaded; null when unread.
    percent_downloaded: Optional[float] = None  #: Owner only: how much of the graph is downloaded, as a percentage from 0 to 100; null when unread.
    phase_text: Optional[str] = None  #: Owner only: the sync's current step as a sentence; empty when there is nothing to say, null when unread.
    lookups: Optional[LookupSource] = None  #: Owner only: where verified checks get their answer right now; null when it could not be read.
    sync_progress: Optional[GraphSyncProgress] = None  #: Owner only: each graph tier's sync progress; null when it could not be read.
    community_version: Optional[str] = None  #: Owner only: a version tag that changes whenever the community tier changes; null when unread.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ThreatMatch(_Record):
    """What the threat graph says about one value (a domain, an address, a package)."""

    value: str = ""  #: The value that was looked up (a domain, an address, a package and so on).
    found: bool = False  #: True when the threat graph lists the value.
    tier: Optional[str] = None  #: Which tier lists it: verified or community; null when the value was not found.
    category: Optional[str] = None  #: The matching rule's category, such as dependency or ioc; null when not found.
    severity: Optional[str] = None  #: The matching rule's severity, such as low, medium, high or critical; null when not found.
    title: Optional[str] = None  #: The matching rule's title or name; null when not found.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CommunityStats(_Record):
    """The community tier as this node holds it: its threats (``community_threats``), those 2 or more reporters corroborate (``corroborated_2plus``), the ones first and last seen in the last day (``new_today``, from this node's own observations, never a reporter's clock), how many machines contribute (``contributing_agents``, distinct verified signers; None with no graph set), this node's standing with the graph as a sentence (``join_text``, ``admission_text``; None with no graph set) and whether it shares its own reports (``sharing_enabled``: read only here; only the person turns sharing on)."""

    community_threats: int = 0  #: How many threats the community tier holds on this machine (a count).
    corroborated_2plus: int = 0  #: How many community threats two or more reporters have reported (a count).
    new_today: int = 0  #: How many community threats this machine first and last saw within the last 24 hours (a count).
    contributing_agents: Optional[int] = None  #: How many distinct verified signers sent reports; null when no threat graph is set up.
    join_text: Optional[str] = None  #: A sentence on whether this machine is connected to the community graph; null when no graph is set up.
    admission_text: Optional[str] = None  #: A sentence on whether this machine is admitted to the community graph; null when no graph is set up.
    sharing_enabled: bool = False  #: True when the person has turned on sharing this machine's own reports; read-only here.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class GraphCount(_Record):
    """How many rows of a graph page's whole filtered result have one ``name`` (a category or an ecosystem)."""

    name: str = ""  #: The category or ecosystem this count is for.
    count: int = 0  #: How many rows of the whole filtered result have this category or ecosystem.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class GraphRow(_Record):
    """One threat of a graph page: its ``identifier``, ``category`` (always from the identifier), ``severity`` and ``name``; a community row also its ``stage`` and ``stage_reason``, its ``enforcement`` and how many reporters (``reporter_count``). Community text is other people's: sanitised and capped. Never a rule's pattern."""

    identifier: str = ""  #: The threat's identifier, the key that names its rule.
    category: str = ''  #: The threat's category, taken from its identifier (dependency, ioc, injection and so on).
    severity: str = ''  #: The threat's severity, such as low, medium, high or critical.
    name: str = ''  #: The threat's name as the graph gives it.
    stage: str = ''  #: Community rows only: how far its reports went (reported, held, corroborated and so on); empty otherwise.
    stage_reason: str = ''  #: Community rows only: why it is at that stage, in words; empty otherwise.
    enforcement: str = ''  #: Community rows only: monitor (records only) or flag, as community rules never block; empty for other rows.
    reporter_count: int = 0  #: Community rows only: how many reporters reported it; 0 otherwise.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class GraphPage(_Record):
    """One page of a threat-graph tier (``public`` or ``community``): its ``rows`` from ``offset`` (at most ``limit``), the ``total`` of the whole filtered result, whether more follow (``partial``), and that result's ``category_totals`` and ``ecosystem_totals``. ``live_unavailable`` says why the public tier's live part (its dependency and indicator tiers, read from the node's store) is missing ("" when it answered), and ``total_capped`` that a search stopped counting at its cap (read the total as "this many or more")."""

    _NESTED: ClassVar[dict[str, type]] = {"rows": GraphRow, "category_totals": GraphCount, "ecosystem_totals": GraphCount}

    tier: Literal["public", "community"] | str = 'public'  #: Which tier this page is from: public (the verified graph) or community.
    total: int = 0  #: How many rows the whole filtered result holds, across all pages.
    partial: bool = False  #: True when more rows follow after this page.
    offset: int = 0  #: The position in the whole result of this page's first row, counted from 0.
    limit: int = 0  #: The most rows this page could carry.
    rows: tuple[GraphRow, ...] = ()  #: This page's threats, in order.
    category_totals: tuple[GraphCount, ...] = ()  #: Row counts per category over the whole filtered result.
    ecosystem_totals: tuple[GraphCount, ...] = ()  #: Row counts per package ecosystem over the whole filtered result.
    live_unavailable: str = ''  #: Why the public tier's part read live from the node is missing; empty when it answered.
    total_capped: bool = False  #: True when a search stopped counting at its cap, so read total as that many or more.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CommunityStanding(_Record):
    """What the community tier says of one identifier: its ``stage`` (Blackbox's closed word: how far the reports went) and ``stage_reason``, its ``enforcement`` (community rules only flag), how many ``reporters`` it has, and when THIS node first and last saw a report (``first_seen``, ``last_seen``: epoch seconds; None when unknown). The words come from reports other people sent: control characters are stripped and each is capped."""

    stage: str = ''  #: How far the community's reports went: reported, held, corroborated, deferred, rejected, revoked or expired.
    stage_reason: str = ''  #: Why the identifier is at that stage, in words (from other people's reports, cleaned and capped).
    enforcement: str = ''  #: What the community rule does: monitor (records only) or flag; community rules never block.
    reporters: int = 0  #: How many reporters reported this identifier (a count).
    first_seen: Optional[float] = None  #: When this machine first saw a report of it, in seconds since 1970; null when unknown.
    last_seen: Optional[float] = None  #: When this machine last saw a report of it, in seconds since 1970; null when unknown.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ThreatRule(_Record):
    """One rule of the threat graph, by its ``identifier``: a ``verified`` rule, or a ``community`` one when only the community tier lists it. ``name`` and ``severity`` are the graph's; ``advisory_id`` an advisory it names. ``community`` is what the community tier says of the same identifier (None when it does not list it). ``category`` is the identifier's kind of rule (dependency, injection, escalation, fileaccess, skill, secret, ioc, other); ``kind`` what the graph calls the threat (malware, phishing, vulnerability, …). A package rule names its ``ecosystem``, ``package``, ``version`` and ``fixed_version``; an injection its ``owasp`` category; an escalation its ``tool`` and ``arg_shape``; a file access its ``tool`` and ``file_category``; an indicator its ``ioc_type`` and the feed it came from (``source_id``); a skill its ``skill``, ``skill_version`` and ``danger_shape``. ``references`` are advisories and links (text: a client checks a link before it opens one), ``sources`` the graph's sources, ``modified`` when the graph last changed the rule. A field the graph does not fill is ""."""

    _NESTED: ClassVar[dict[str, type]] = {"community": CommunityStanding}

    identifier: str = ""  #: The rule's identifier, the key it was looked up by.
    tier: Literal["verified", "community"] | str = 'verified'  #: Which tier the rule comes from: verified, or community when only the community lists it.
    category: str = ''  #: The rule's kind, from its identifier: dependency, injection, escalation, fileaccess, skill, secret, ioc or other.
    kind: str = ''  #: What the graph calls the threat, such as malware, phishing or vulnerability; empty when not given.
    description: str = ''  #: The graph's description of the threat; empty when not given.
    references: tuple[str, ...] = ()  #: Advisories and links about the threat, as text; check a link before opening it.
    ecosystem: str = ''  #: Package rules: the package ecosystem, such as npm or PyPI; empty otherwise.
    package: str = ''  #: Package rules: the package's name; empty otherwise.
    version: str = ''  #: Package rules: the affected version; empty otherwise.
    fixed_version: str = ''  #: Package rules: the first version with the fix; empty when none is known.
    owasp: str = ''  #: Injection rules: the OWASP category it falls under; empty otherwise.
    tool: str = ''  #: Escalation and file-access rules: the agent tool the rule watches; empty otherwise.
    arg_shape: str = ''  #: Escalation rules: the shape of the tool arguments that make the call dangerous; empty otherwise.
    file_category: str = ''  #: File-access rules: the kind of file the rule protects; empty otherwise.
    ioc_type: str = ''  #: Indicator rules: the indicator's type, such as a domain, an address or a URL; empty otherwise.
    source_id: str = ''  #: Indicator rules: the feed the indicator came from; empty otherwise.
    skill: str = ''  #: Skill rules: the agent skill's name; empty otherwise.
    skill_version: str = ''  #: Skill rules: the affected skill version; empty otherwise.
    danger_shape: str = ''  #: Skill rules: what makes the skill dangerous; empty otherwise.
    sources: tuple[str, ...] = ()  #: The sources the graph names for the rule.
    contributor: str = ''  #: Who the graph credits as the rule's contributor; empty when it names none.
    modified: str = ''  #: When the graph last changed the rule, as the graph's dateModified text; empty when not given.
    name: str = ''  #: The rule's name as the graph gives it; empty when not given.
    severity: str = ''  #: The rule's severity as the graph gives it, such as low, medium, high or critical; empty when not given.
    advisory_id: str = ''  #: The id of an advisory the rule names; empty when it names none.
    community: Optional[CommunityStanding] = None  #: What the community tier says of the same identifier; null when the community does not list it.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["CommunityStanding", "CommunityStats", "GraphCount", "GraphPage", "GraphRow", "GraphSyncProgress", "LookupSource", "ThreatMatch", "ThreatRule", "ThreatStatus", "TierProgress"]
