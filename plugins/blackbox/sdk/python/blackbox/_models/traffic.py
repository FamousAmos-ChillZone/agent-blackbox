"""The engine SDK's traffic screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/traffic_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping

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


__all__ = ["AppConnection", "AppTraffic", "DiskUse", "NetworkTraffic", "SystemStatus"]
