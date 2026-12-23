"""The engine SDK's exposure screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/network/exposure_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from ..._record import _Record


@dataclass(frozen=True)
class ProgramSignature(_Record):
    """Who signed a program: how (``apple``, ``app_store``, ``developer_id``, ``development``, ``invalid``, ``unsigned`` …), the signer and team, whether Apple notarised it, and its bundle id, app name and version."""

    kind: str = ""  #: How the program is signed: apple, app_store, developer_id, development, invalid, unsigned and the like.
    signer: str = ''  #: Who signed it, as the signing certificate names them; empty when unsigned.
    team: str = ''  #: The signer's developer team id; empty when none.
    notarised: bool = False  #: Whether Apple notarised the program.
    bundle_id: str = ''  #: The app's bundle id; empty when it is not an app bundle.
    app_name: str = ''  #: The app's name; empty when not known.
    version: str = ''  #: The app's version; empty when not known.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ExposedListener(_Record):
    """A program listening for connections: protocol, address and port, the program and its process, the service the port is known as ("" none), how risky and why, who signed it (None: not read or none), since when (None: not known), whether it is Blackbox's own, and whether it claims to be Blackbox's without being it."""

    _NESTED: ClassVar[dict[str, type]] = {"signature": ProgramSignature}

    protocol: str = ''  #: The socket's protocol: tcp4, tcp6, udp4 or udp6.
    address: str = ''  #: The local IP address it listens on (a wildcard address means every network).
    port: int = 0  #: The local port it listens on.
    program: str = ''  #: The listening program's path or name.
    pid: int = 0  #: The listening program's process id.
    service: str = ''  #: The service this port is commonly known as (Blackbox (this protection) for Blackbox's dashboard); empty when none.
    risk: Literal["critical", "high", "medium", "checking", "low"] | str = 'checking'  #: How risky it is: critical, high, medium or low; checking while its signature is still being read.
    why: str = ''  #: Why it has that risk, in one sentence.
    signature: Optional[ProgramSignature] = None  #: Who signed the program; null when not read yet or no signature was found.
    first_seen: Optional[float] = None  #: When Blackbox first saw it listening, in seconds since 1970; null when not known.
    own: bool = False  #: True only for Blackbox's own dashboard process.
    claims_own: bool = False  #: True when it looks like Blackbox's own threat-graph node but Blackbox cannot prove it is.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class StartupItem(_Record):
    """Something that starts by itself (a launch agent or daemon, a login item, a profile, a kernel extension …): its kind and that in words, its id and label, the program it runs, how risky and why, who signed it, when it was added (None: not known), whether it is Blackbox's own, and whether it claims to be without being it."""

    _NESTED: ClassVar[dict[str, type]] = {"signature": ProgramSignature}

    kind: str = ''  #: What kind of item it is (launch-agent, launch-daemon, login-item, profile, kernel-extension, systemd-unit …).
    kind_name: str = ''  #: The kind in words, as shown to the person.
    id: str = ''  #: The item's identifier as the system reports it.
    label: str = ''  #: The item's label; when the system gives none, its program's file name or Unnamed item, so it is never empty.
    program: str = ''  #: The program it runs; empty when it names none.
    risk: Literal["critical", "high", "medium", "checking", "low"] | str = 'checking'  #: How risky it is: critical, high, medium or low; checking while its signature is still being read.
    why: str = ''  #: Why it has that risk, in one sentence.
    signature: Optional[ProgramSignature] = None  #: Who signed the program it runs; null when not read or none.
    added_at: Optional[float] = None  #: When Blackbox first saw the item, in seconds since 1970; null when not known.
    own: bool = False  #: Whether it is one of Blackbox's own startup items.
    claims_own: bool = False  #: True when it looks like one of Blackbox's own startup items but Blackbox cannot prove it is.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class TamperStatus(_Record):
    """The tamper look: whether it was checked; with DNS Shield on, whether the system still asks Blackbox's resolver (``dns_ok``; None unchecked); the DNS servers in use, proxies set, VPNs up, the firewall's state, and whether the tamper guard is on (None unchecked)."""

    checked: bool = False  #: Whether the helper has reported the network settings; when false the other fields are empty.
    dns_shield: Optional[bool] = None  #: Whether DNS Shield is in effect now; null when not checked.
    dns_servers: tuple[str, ...] = ()  #: The DNS servers the system uses, in order.
    dns_ok: Optional[bool] = None  #: With DNS Shield on, whether the system still asks Blackbox's resolver first; null when not checked.
    proxy: tuple[str, ...] = ()  #: The kinds of proxy set: http, https, socks, auto-config or auto-discovery; empty when none.
    vpn_count: int = 0  #: How many VPN connections are up.
    firewall: str = ''  #: The system firewall's state: on, off, block-all or unknown.
    guard: Optional[bool] = None  #: Whether the tamper guard, which puts these settings back when changed, is on; null when not checked.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ExposureView(_Record):
    """What is exposed on this machine, from the helper's latest system report: ``watching`` False when there is none (then nothing else is filled), when it was taken, the listeners, the startup items and the tamper look."""

    _NESTED: ClassVar[dict[str, type]] = {"listeners": ExposedListener, "startup": StartupItem, "tamper": TamperStatus}

    watching: bool = False  #: Whether a fresh report from the system protection helper is in hand; when false nothing else is filled.
    updated_at: Optional[float] = None  #: When the helper's report was taken, in seconds since 1970; null when none.
    listeners: tuple[ExposedListener, ...] = ()  #: The programs listening for connections, riskiest first.
    startup: tuple[StartupItem, ...] = ()  #: The things that start by themselves, riskiest first.
    tamper: Optional[TamperStatus] = None  #: The look at network settings that could be tampered with; always present, never null.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PostureCheck(_Record):
    """One posture check: its id and title, its status, why, the one-click fix that would set it right ("" none), the System Settings link where the person sets it, more detail, and its weight in the score."""

    id: str = ""  #: The check's id (for example firewall, filevault, remote-login).
    title: str = ''  #: The check's name as shown to the person.
    status: Literal["ok", "warn", "bad", "unknown"] | str = 'unknown'  #: The outcome: ok (set right), warn (partly), bad (needs fixing) or unknown (could not tell).
    why: str = ''  #: Why the setting matters, in one sentence.
    fix: str = ''  #: The id of a one-click fix the helper can apply (as PostureFix names it); empty when none.
    settings: str = ''  #: A link that opens the system settings page where the person changes it; empty when none.
    detail: str = ''  #: More detail on what was found; empty when none.
    weight: int = 0  #: How much the check counts towards the score.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PostureView(_Record):
    """How well this machine is set up, from the helper's latest system report: whether it is watched and checked, when, the score out of 100 (None when no check is known), each check, the fixes the person wants and those the helper applied."""

    _NESTED: ClassVar[dict[str, type]] = {"checks": PostureCheck}

    watching: bool = False  #: Whether a fresh report from the system protection helper is in hand.
    checked: bool = False  #: Whether that report held the facts the posture checks need.
    updated_at: Optional[float] = None  #: When the helper's report was taken, in seconds since 1970; null when none.
    score: Optional[int] = None  #: The weighted share of known checks that pass, 0 to 100 (a warning counts half); null when no check is known.
    checks: tuple[PostureCheck, ...] = ()  #: Each posture check and its outcome.
    wanted: tuple[str, ...] = ()  #: The ids of the one-click fixes the person asked for.
    applied: tuple[str, ...] = ()  #: The ids of the fixes the helper reports it applied.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PostureFix(_Record):
    """Ask for a one-click fix (``apply`` true: at once) or its undo (false: undoing a fix the person wanted waits for the person); the system protection helper applies it."""

    fix: str = ""  #: The id of the one-click fix (a PostureCheck's fix).
    apply: bool = True  #: True to apply the fix at once; false to undo it, which waits for the person's approval.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PostureFixes(_Record):
    """The fixes the person wants now."""

    wanted: tuple[str, ...] = ()  #: The ids of the one-click fixes the person wants now.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PostureRefreshRequested(_Record):
    """The helper was asked for a fresh posture look (``refresh``: the request's counter)."""

    refresh: int = 0  #: The request counter after this ask; it goes up by one with each refresh asked for.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class TamperGuardChange(_Record):
    """Switch the tamper guard on (at once) or off (while it is on, that waits for the person)."""

    on: bool = False  #: True switches the tamper guard on at once; false switches it off, which waits for the person while it is on.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class TamperGuardState(_Record):
    """Whether the tamper guard is on."""

    on: bool = False  #: Whether the tamper guard is on.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ExposedListener", "ExposureView", "PostureCheck", "PostureFix", "PostureFixes", "PostureRefreshRequested", "PostureView", "ProgramSignature", "StartupItem", "TamperGuardChange", "TamperGuardState", "TamperStatus"]
