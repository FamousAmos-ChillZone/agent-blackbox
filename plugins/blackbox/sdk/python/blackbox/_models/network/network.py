"""The engine SDK's network screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/network/network_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from ..._record import _Record


@dataclass(frozen=True)
class PublicList(_Record):
    """One public blocklist: its id and name, how many names it holds, its ``problem`` ("" none), whether its new size is ``refused`` until the person accepts it, and the date of the copy in use."""

    id: str = ""  #: The public blocklist's id, as ListSizeAcceptance and the shield's settings name it.
    name: str = ''  #: The blocklist's name as shown to the person.
    names: int = 0  #: How many domain names the copy in use blocks; 0 when no copy is in use.
    problem: str = ''  #: Why the list blocks nothing (not downloaded yet, or the download failed); empty when it works.
    refused: bool = False  #: True after any failed download of the list while an older copy stays in use.
    copy_date: str = ''  #: The UTC date (YYYY-MM-DD) the copy in use was downloaded; empty unless a newer download was refused.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class BruteForce(_Record):
    """The automatic block of addresses that fail to log in: on or off, after how many failures within how many minutes, for how many minutes."""

    enabled: bool = False  #: Whether the automatic block of addresses that keep failing to log in is switched on.
    failures: int = 0  #: How many failed logins from one address, within the window, block that address.
    window_minutes: int = 0  #: How far back, in minutes, failed logins are counted.
    block_minutes: int = 0  #: How long, in minutes, an address the automatic block catches stays blocked.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AutoBlock(_Record):
    """Whether the automatic block is in force now, and ``because`` of what (``ssh-access``: SSH access's level puts it in force, so it can not be switched off here)."""

    in_force: bool = False  #: Whether the automatic block acts now, by its own switch or because SSH access requires it.
    because: str = ''  #: Why it acts: switch (its own switch), ssh-access (SSH access's level, so it can not be switched off), or empty when off.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class BlockedAddress(_Record):
    """One address blocked from logging in: which, why, and until when (seconds since the epoch; 0: until unblocked)."""

    ip: str = ""  #: The IP address refused inbound.
    reason: str = ''  #: Why it is blocked, in words (for example "blocked by you" or "5 failed logins").
    until: float = 0.0  #: When the block ends by itself, in seconds since 1970.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FailedLogin(_Record):
    """One address that failed to log in lately: how many times, as which users, and when last."""

    ip: str = ""  #: The IP address that failed to log in.
    count: int = 0  #: How many failed logins came from it in the last few minutes.
    users: tuple[str, ...] = ()  #: The user names it tried (at most five).
    last: float = 0.0  #: When its latest failed login happened, in seconds since 1970.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class EnforcerStatus(_Record):
    """The system protection helper as it last reported (each protection ``*_active`` only while the person's settings want it AND a fresh report says it is in effect, never a saved flag): installed, running, DNS Shield, the firewall, the cut, SSH lockdown and the remote lock in force; why a protection is not applied (``errors``: protection -> the helper's words); whether pf is really enabled and the resolver answers (None: the helper did not say); connections cut in all; when it reported (None: never); and its counts: DNS queries, firewall drops and names refused in all."""

    installed: bool = False  #: Whether the system protection helper is installed.
    running: bool = False  #: Whether the helper is running, by a fresh report.
    dns_active: bool = False  #: Whether DNS Shield is wanted and a fresh helper report says it is in effect.
    firewall_active: bool = False  #: Whether the threat firewall is wanted and a fresh helper report says it is in effect.
    cut_active: bool = False  #: Whether cutting malicious connections is wanted and a fresh helper report says it is in effect.
    ssh_lockdown_active: bool = False  #: Whether SSH lockdown is wanted and a fresh helper report says it is in effect.
    remote_lock_active: bool = False  #: Whether the remote-access lock is in effect, by a fresh helper report.
    errors: Mapping[str, str] = field(default_factory=dict)  #: Why a wanted protection is not applied: protection name to the helper's words; empty when none.
    pf_enabled: Optional[bool] = None  #: Whether the system packet filter is really enabled; null when the helper did not say.
    resolver_ok: Optional[bool] = None  #: Whether Blackbox's DNS resolver answers; null when the helper did not say.
    cut_total: int = 0  #: How many connections have been cut in all.
    reported_at: Optional[float] = None  #: When the helper last reported, in seconds since 1970; null when it never has.
    queries: int = 0  #: How many DNS queries the helper has answered in all.
    firewall_dropped: int = 0  #: Packets (not connections) the helper's firewall rules dropped, its live counter; 0 while the firewall is off.
    blocked_total: int = 0  #: How many domain name lookups have been refused in all.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class GraphState(_Record):
    """The threat graph as Network Shield uses it: ``ready`` (lists in hand and the graph answering), ``reachable`` (None: not asked yet), ``loading`` (no lists yet), ``keeping_last_lists`` (the graph does not answer, so the lists last applied stay), ``syncing``, ``complete`` (the whole graph read), and how many domains and addresses it lists."""

    ready: bool = False  #: Whether blocklists from the threat graph are in hand and the graph is not known to be down.
    reachable: Optional[bool] = None  #: Whether the threat graph answers now; null when not asked yet.
    loading: bool = False  #: True while no lists have been read from the graph yet.
    keeping_last_lists: bool = False  #: True when the graph does not answer, so the lists last applied stay in use.
    syncing: bool = False  #: True while this machine is still downloading the threat graph.
    complete: bool = False  #: True once the whole graph has been downloaded and read.
    domains: int = 0  #: How many domains the threat graph lists.
    ips: int = 0  #: How many IP addresses the threat graph lists.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class BlockedName(_Record):
    """A name the helper refused: the name, which list refused it (``verified``, the public ``lists``, the person's ``block``), how many times, and when (the latest)."""

    domain: str = ""  #: The domain name that was refused.
    list: str = ''  #: Which list refused it: verified (the threat graph), lists (a public blocklist) or block (the person's own).
    count: int = 0  #: How many times it was refused (for a recent-blocks row, the count that report gave).
    at: float = 0.0  #: When it was last refused, in seconds since 1970 (for a recent-blocks row, that report's time).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NetworkAlert(_Record):
    """One of the shield's alerts (SSH and login files, remote access, the system watch): its kind, when, how serious, one sentence, and a title ("" none)."""

    kind: str = ""  #: What kind of alert it is.
    at: float = 0.0  #: When it happened, in seconds since 1970.
    severity: Literal["info", "low", "medium", "high", "critical"] | str = 'info'  #: How serious it is: info, low, medium, high or critical.
    text: str = ''  #: What happened, in one sentence.
    title: str = ''  #: A short title for the alert; empty when its source gives none (no source sets one today).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NetworkOverview(_Record):
    """The Network Shield page's top: the protections in force, whether it blocks, whether the system protection helper is installed and an add-on is registered, the enforcer, the threat graph's state, the busiest refused names and the latest alerts. The shield's settings are ``shields.settings``'s."""

    _NESTED: ClassVar[dict[str, type]] = {"enforcer": EnforcerStatus, "graph": GraphState, "top_blocked": BlockedName, "alerts": NetworkAlert}

    protections: tuple[str, ...] = ()  #: The protections switched on (dns, firewall, lockdown, cut, ssh-lockdown).
    blocking: bool = False  #: Whether Network Shield blocks (true) or only watches and flags (false).
    helper: bool = False  #: Whether the system protection helper is installed.
    addons: bool = False  #: Whether an add-on that extends Network Shield is registered.
    enforcer: EnforcerStatus = field(default_factory=EnforcerStatus)  #: The system protection helper as it last reported.
    graph: GraphState = field(default_factory=GraphState)  #: The threat graph's state as Network Shield uses it.
    top_blocked: tuple[BlockedName, ...] = ()  #: The most often refused domain names.
    alerts: tuple[NetworkAlert, ...] = ()  #: The latest alerts, newest first.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteWho(_Record):
    """Who a remote session comes from: its address, and the names this machine knows for it (its Tailscale name, its host name; "" when none)."""

    ip: str = ""  #: The remote IP address the session comes from.
    tailscale_name: str = ''  #: The Tailscale name this machine knows for that address; empty when none.
    host: str = ''  #: The host name this machine knows for that address; empty when none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteProcess(_Record):
    """A process running in a remote session: its process id, its name and its executable's path (never its arguments)."""

    pid: int = 0  #: The process id.
    name: str = ''  #: The process's name.
    path: str = ''  #: The path of the process's executable (never its arguments); empty when not known.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteSession(_Record):
    """One remote session into this machine now: its id (what ``end_session`` names), how it came in (``how``: ssh, tailscale-ssh, screen-sharing, remote-desktop, smb, remote-apple-events) and that in words, how it logged in, the key it used, the user, the remote address and port, this machine's port, the session's process, when it started (unix seconds), how long it has run (seconds), who it is, and the processes in it."""

    _NESTED: ClassVar[dict[str, type]] = {"who": RemoteWho, "processes": RemoteProcess}

    id: str = ""  #: The session's id, which SessionEnd names to end it.
    how: str = ''  #: How it came in: ssh, tailscale-ssh, screen-sharing, remote-desktop, smb or remote-apple-events.
    how_label: str = ''  #: How it came in, in words (for example Screen Sharing).
    method: str = ''  #: How it logged in: publickey, password, keyboard-interactive, or empty when not known.
    fingerprint: str = ''  #: The SHA256 fingerprint of the key it logged in with; empty when none.
    user: str = ''  #: The user it logged in as.
    remote_ip: str = ''  #: The remote IP address.
    remote_port: int = 0  #: The remote port.
    local_port: int = 0  #: This machine's port it connected to.
    pid: int = 0  #: The process id of the session's process.
    started: float = 0.0  #: When the session started, in seconds since 1970.
    duration: int = 0  #: How long the session has run, in seconds.
    who: Optional[RemoteWho] = None  #: Who the remote address is: its IP, with its Tailscale name and host name when this machine knows them; always filled.
    processes: tuple[RemoteProcess, ...] = ()  #: The processes running in the session.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteAlert(_Record):
    """One recent remote-access event: its kind, when, how serious, one sentence, and the address it names ("" none)."""

    kind: str = ""  #: What happened (for example remote-session-new, remote-auth-failed, remote-auto-blocked).
    at: float = 0.0  #: When it happened, in seconds since 1970.
    severity: Literal["info", "low", "medium", "high", "critical"] | str = 'info'  #: How serious it is: info, low, medium, high or critical.
    text: str = ''  #: What happened, in one sentence.
    remote_ip: str = ''  #: The remote IP address the event names; empty when none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteService(_Record):
    """One way into this machine the system can switch on (Remote Login, Screen Sharing …): its id, its name, on or off."""

    id: str = ""  #: The service's id (remote_login, screen_sharing, remote_management, file_sharing, remote_apple_events).
    label: str = ''  #: The service's name as shown to the person.
    on: bool = False  #: Whether the service is switched on.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteTool(_Record):
    """A remote-control app (TeamViewer, AnyDesk …) or a tunnel (ngrok, an SSH port forward …) found running: its id and name, which it is, its processes, whether it holds a connection or listens now, and the local ports it listens on (a forward's)."""

    id: str = ""  #: The tool's id in Blackbox's catalogue of remote-control apps and tunnels, or ssh-forward-<pid> for an SSH port forward.
    name: str = ''  #: The tool's name.
    kind: Literal["app", "tunnel"] | str = 'app'  #: What it is: app (a remote-control app) or tunnel (a tunnel or port forward).
    pids: tuple[int, ...] = ()  #: The process ids of its running processes.
    active: bool = False  #: Whether it holds a connection or listens now.
    ports: tuple[int, ...] = ()  #: The local ports it listens on (a forward's); empty when none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteAccess(_Record):
    """Remote access to this machine: whether the helper reports it (``watching``), whether remote access is locked (``lock``, the saved setting) and whether that lock is in force now (``lock_active``, as the helper measured it), the automatic block (its settings and whether it is in force), the addresses it blocked and the failed logins; the live sessions, the recent alerts, the failed logins per minute over the last half hour (oldest first), the remote services, and the remote-control apps and tunnels running."""

    _NESTED: ClassVar[dict[str, type]] = {"brute_force": BruteForce, "auto_block": AutoBlock, "blocked": BlockedAddress, "failed_logins": FailedLogin, "sessions": RemoteSession, "recent": RemoteAlert, "services": RemoteService, "apps": RemoteTool, "tunnels": RemoteTool}

    watching: bool = False  #: Whether the system protection helper reports remote access (a fresh report is in hand).
    lock: bool = False  #: Whether remote access is set to locked (the saved setting).
    lock_active: bool = False  #: Whether the lock was in effect in the helper's last snapshot, however old; EnforcerStatus.remote_lock_active is the fresh reading.
    brute_force: BruteForce = field(default_factory=BruteForce)  #: The automatic block's settings.
    auto_block: AutoBlock = field(default_factory=AutoBlock)  #: Whether the automatic block acts now, and why.
    blocked: tuple[BlockedAddress, ...] = ()  #: The addresses blocked from logging in now.
    failed_logins: tuple[FailedLogin, ...] = ()  #: The addresses that failed to log in lately, most failures first.
    sessions: tuple[RemoteSession, ...] = ()  #: The live remote sessions into this machine.
    recent: tuple[RemoteAlert, ...] = ()  #: The recent remote-access events, newest first.
    failed_timeline: tuple[int, ...] = ()  #: Failed logins per minute over the last 30 minutes, oldest first.
    services: tuple[RemoteService, ...] = ()  #: The ways into this machine the system can switch on, and whether each is on.
    apps: tuple[RemoteTool, ...] = ()  #: The remote-control apps found running.
    tunnels: tuple[RemoteTool, ...] = ()  #: The tunnels and port forwards found running.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteLock(_Record):
    """What a remote write answers: the lock, the automatic block's settings and the blocked addresses."""

    _NESTED: ClassVar[dict[str, type]] = {"brute_force": BruteForce, "blocked": BlockedAddress}

    lock: bool = False  #: Whether remote access is set to locked.
    brute_force: BruteForce = field(default_factory=BruteForce)  #: The automatic block's settings.
    blocked: tuple[BlockedAddress, ...] = ()  #: The addresses blocked from logging in now.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SessionEnd(_Record):
    """End a live remote session (its ``RemoteSession.id``); the system protection helper ends it."""

    session_id: str = ""  #: The id of the live remote session to end (a RemoteSession's id).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SessionEndRequested(_Record):
    """The helper was asked to end this session."""

    requested: bool = True  #: Whether the system protection helper was asked to end the session.
    session_id: str = ''  #: The id of the session it was asked to end.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AddressBlock(_Record):
    """Refuse an address inbound for *minutes* (5 to 10080; 60 when not given): applies at once (it only protects more). Never this machine's own address."""

    ip: str = ""  #: The IP address to refuse inbound (never this machine's own).
    minutes: int = 60  #: How long to block it, in minutes (5 to 10080; 60 when not given).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshSettingsChange(_Record):
    """Set SSH access's ``level`` (lowering it waits for the person) and/or remove stored approvals that are not in force, by their ``text`` (at once)."""

    level: Optional[str] = None  #: The SSH access level to set: flag, strict or maximum; null leaves it (lowering it waits for the person).
    remove_unreadable: tuple[str, ...] = ()  #: The texts of stored approvals that are not in force, to remove at once; empty removes none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyApproval(_Record):
    """Approve the key with this fingerprint for these users, with a label the person gives it (that waits for the person; "" lets the shield label it with the key's comment)."""

    fingerprint: str = ""  #: The SHA256 fingerprint of the key to approve.
    users: tuple[str, ...] = ()  #: The user names the key is approved for.
    label: str = ''  #: A label for the key; empty labels it with the key's own comment.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyChoice(_Record):
    """One key, by its SHA256 fingerprint (an unapproval applies at once)."""

    fingerprint: str = ""  #: The SHA256 fingerprint of the key.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyRemoval(_Record):
    """Remove this key from this user's authorized-keys file (the helper does it)."""

    user: str = ""  #: The user whose authorized-keys file the key is removed from.
    fingerprint: str = ""  #: The SHA256 fingerprint of the key to remove.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyRemovalRequested(_Record):
    """A removal was handed to the system protection helper (read SSH access again to see it gone)."""

    requested: bool = True  #: Whether the removal was handed to the system protection helper (read SSH access again to see it gone).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ListSizeAcceptance(_Record):
    """Accept a public list's new size (that waits for the person); answers every list."""

    list: str = ""  #: The id of the public blocklist whose new size to accept (a PublicList's id).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteSettingsChange(_Record):
    """Lock or unlock remote access, switch the automatic block on or off, and/or set its rules: how many failed logins (``brute_force_failures``, 3 to 50) within how many minutes (``brute_force_window_minutes``, 1 to 120) block an address for how long (``brute_force_block_minutes``, 5 to 10080). Unlocking, switching it off and any looser rule (more failures, a shorter window, a shorter block) wait for the person; the rest apply at once."""

    lock: Optional[bool] = None  #: True locks remote access, false unlocks it (that waits for the person); null leaves it.
    brute_force_enabled: Optional[bool] = None  #: True switches the automatic block on, false off (that waits for the person); null leaves it.
    brute_force_failures: Optional[int] = None  #: Failed logins that block an address, 3 to 50 (more waits for the person); null leaves it.
    brute_force_window_minutes: Optional[int] = None  #: Minutes over which failures count, 1 to 120 (shorter waits for the person); null leaves it.
    brute_force_block_minutes: Optional[int] = None  #: Minutes an address stays blocked, 5 to 10080 (shorter waits for the person); null leaves it.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AddressUnblock(_Record):
    """Unblock one address (that waits for the person)."""

    ip: str = ""  #: The IP address to unblock (that waits for the person).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Freeze(_Record):
    """Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay reachable, and the person can lift it themselves (``shields.network.unfreeze``, which waits for them). *reason* is shown with the freeze ("" says it was frozen by the person); *auto_release_seconds* lifts it by itself after that long (0 never). A full freeze, which only the organisation can lift, is never a client's."""

    reason: str = ''  #: Why the machine is frozen, shown with the freeze; empty says the person froze it.
    auto_release_seconds: int = 0  #: Seconds after which the freeze lifts by itself; 0 never.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Unfreeze(_Record):
    """Lift this machine's freeze: ``local`` (the person's own yes), ``code`` with the organisation's ``release_code``, or ``organisation`` with its signed release (``signature_hex``, an ed25519 signature, and the ``command_id``, ``expires_at`` and ``machine_id`` it is bound to). Lifting a freeze in force waits for the person; the held approval never keeps the release code."""

    by: Literal["local", "code", "organisation"] | str = 'local'  #: How the freeze is lifted: local (the person's yes), code (the organisation's release code) or organisation (its signed release).
    release_code: str = ''  #: The organisation's release code, when by is code; never kept in the held approval.
    signature_hex: str = ''  #: The organisation's ed25519 signature of the release, in hex, when by is organisation.
    command_id: str = ''  #: The id of the organisation's release command the signature is bound to.
    expires_at: int = 0  #: When the signed release stops being valid, in seconds since 1970.
    machine_id: str = ''  #: The id of the machine the signed release is bound to.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AddressBlock", "AddressUnblock", "AutoBlock", "BlockedAddress", "BlockedName", "BruteForce", "EnforcerStatus", "FailedLogin", "Freeze", "GraphState", "ListSizeAcceptance", "NetworkAlert", "NetworkOverview", "PublicList", "RemoteAccess", "RemoteAlert", "RemoteLock", "RemoteProcess", "RemoteService", "RemoteSession", "RemoteSettingsChange", "RemoteTool", "RemoteWho", "SessionEnd", "SessionEndRequested", "SshKeyApproval", "SshKeyChoice", "SshKeyRemoval", "SshKeyRemovalRequested", "SshSettingsChange", "Unfreeze"]
