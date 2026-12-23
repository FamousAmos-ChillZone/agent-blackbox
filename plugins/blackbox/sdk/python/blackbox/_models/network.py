"""The engine SDK's network screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/network_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class DiskUse(_Record):
    """One mounted disk: where it is mounted and how full it is (percent)."""

    mount: str = ""
    percent: float = 0.0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SystemStatus(_Record):
    """The machine now: CPU and memory use (percent), its disks, and how long it has been up (seconds)."""

    _NESTED: ClassVar[dict[str, type]] = {"disks": DiskUse}

    taken_at: float = 0.0
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    disks: tuple[DiskUse, ...] = ()
    uptime_seconds: float = 0.0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AppConnection(_Record):
    """One open connection of a program: ``local`` for this machine talking to itself (127.0.0.0/8, ::1); the remote address and port; ``in`` when the remote side opened it; ``threat`` names the verified graph's listing of the remote address ("" none)."""

    remote_ip: str = ""
    remote_port: int = 0
    direction: str = 'out'
    local: bool = False
    threat: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AppTraffic(_Record):
    """One program with open connections: its name, the AI agent it belongs to ("" none) and its connections."""

    _NESTED: ClassVar[dict[str, type]] = {"connections": AppConnection}

    name: str = ""
    agent: str = ''
    connections: tuple[AppConnection, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NetworkTraffic(_Record):
    """Which programs talk to the internet now: bytes per second in and out (internet, then loopback) and each program. ``available`` False with ``reason`` when the system can not be read (then nothing else is filled)."""

    _NESTED: ClassVar[dict[str, type]] = {"apps": AppTraffic}

    taken_at: float = 0.0
    available: bool = True
    reason: str = ''
    rate_in: int = 0
    rate_out: int = 0
    local_rate_in: int = 0
    local_rate_out: int = 0
    apps: tuple[AppTraffic, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PublicList(_Record):
    """One public blocklist: its id and name, how many names it holds, its ``problem`` ("" none), whether its new size is ``refused`` until the person accepts it, and the date of the copy in use."""

    id: str = ""
    name: str = ''
    names: int = 0
    problem: str = ''
    refused: bool = False
    copy_date: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class BruteForce(_Record):
    """The automatic block of addresses that fail to log in: on or off, after how many failures within how many minutes, for how many minutes."""

    enabled: bool = False
    failures: int = 0
    window_minutes: int = 0
    block_minutes: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AutoBlock(_Record):
    """Whether the automatic block is in force now, and ``because`` of what (``ssh-access``: SSH access's level puts it in force, so it can not be switched off here)."""

    in_force: bool = False
    because: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class BlockedAddress(_Record):
    """One address blocked from logging in: which, why, and until when (seconds since the epoch; 0: until unblocked)."""

    ip: str = ""
    reason: str = ''
    until: float = 0.0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FailedLogin(_Record):
    """One address that failed to log in lately: how many times, as which users, and when last."""

    ip: str = ""
    count: int = 0
    users: tuple[str, ...] = ()
    last: float = 0.0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteAccess(_Record):
    """Remote access to this machine: whether the helper reports it (``watching``), whether remote access is locked (``lock``, the saved setting) and whether that lock is in force now (``lock_active``, as the helper measured it), the automatic block (its settings and whether it is in force), the addresses it blocked and the failed logins."""

    _NESTED: ClassVar[dict[str, type]] = {"brute_force": BruteForce, "auto_block": AutoBlock, "blocked": BlockedAddress, "failed_logins": FailedLogin}

    watching: bool = False
    lock: bool = False
    lock_active: bool = False
    brute_force: BruteForce = field(default_factory=BruteForce)
    auto_block: AutoBlock = field(default_factory=AutoBlock)
    blocked: tuple[BlockedAddress, ...] = ()
    failed_logins: tuple[FailedLogin, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteLock(_Record):
    """What a remote write answers: the lock, the automatic block's settings and the blocked addresses."""

    _NESTED: ClassVar[dict[str, type]] = {"brute_force": BruteForce, "blocked": BlockedAddress}

    lock: bool = False
    brute_force: BruteForce = field(default_factory=BruteForce)
    blocked: tuple[BlockedAddress, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshSettingsChange(_Record):
    """Set SSH access's ``level`` (lowering it waits for the person) and/or remove stored approvals that are not in force, by their ``text`` (at once)."""

    level: Optional[str] = None
    remove_unreadable: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyApproval(_Record):
    """Approve the key with this fingerprint for these users, with a label the person gives it (that waits for the person; "" lets the shield label it with the key's comment)."""

    fingerprint: str = ""
    users: tuple[str, ...] = ()
    label: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyChoice(_Record):
    """One key, by its SHA256 fingerprint (an unapproval applies at once)."""

    fingerprint: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyRemoval(_Record):
    """Remove this key from this user's authorized-keys file (the helper does it)."""

    user: str = ""
    fingerprint: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyRemovalRequested(_Record):
    """A removal was handed to the system protection helper (read SSH access again to see it gone)."""

    requested: bool = True
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ListSizeAcceptance(_Record):
    """Accept a public list's new size (that waits for the person); answers every list."""

    list: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteSettingsChange(_Record):
    """Lock or unlock remote access, switch the automatic block on or off, and/or set its rules: how many failed logins (``brute_force_failures``, 3 to 50) within how many minutes (``brute_force_window_minutes``, 1 to 120) block an address for how long (``brute_force_block_minutes``, 5 to 10080). Unlocking, switching it off and any looser rule (more failures, a shorter window, a shorter block) wait for the person; the rest apply at once."""

    lock: Optional[bool] = None
    brute_force_enabled: Optional[bool] = None
    brute_force_failures: Optional[int] = None
    brute_force_window_minutes: Optional[int] = None
    brute_force_block_minutes: Optional[int] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AddressUnblock(_Record):
    """Unblock one address (that waits for the person)."""

    ip: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Freeze(_Record):
    """Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay reachable, and the person can lift it themselves (``shields.network.unfreeze``, which waits for them). *reason* is shown with the freeze ("" says it was frozen by the person); *auto_release_seconds* lifts it by itself after that long (0 never). A full freeze, which only the organisation can lift, is never a client's."""

    reason: str = ''
    auto_release_seconds: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Unfreeze(_Record):
    """Lift this machine's freeze: ``local`` (the person's own yes), ``code`` with the organisation's ``release_code``, or ``organisation`` with its signed release (``signature_hex``, an ed25519 signature, and the ``command_id``, ``expires_at`` and ``machine_id`` it is bound to). Lifting a freeze in force waits for the person; the held approval never keeps the release code."""

    by: str = 'local'
    release_code: str = ''
    signature_hex: str = ''
    command_id: str = ''
    expires_at: int = 0
    machine_id: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AddressUnblock", "AppConnection", "AppTraffic", "AutoBlock", "BlockedAddress", "BruteForce", "DiskUse", "FailedLogin", "Freeze", "ListSizeAcceptance", "NetworkTraffic", "PublicList", "RemoteAccess", "RemoteLock", "RemoteSettingsChange", "SshKeyApproval", "SshKeyChoice", "SshKeyRemoval", "SshKeyRemovalRequested", "SshSettingsChange", "SystemStatus", "Unfreeze"]
