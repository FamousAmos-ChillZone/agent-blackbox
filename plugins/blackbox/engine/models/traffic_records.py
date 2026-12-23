"""The engine SDK's records of the machine and its traffic (engine SDK A4; a part of :mod:`engine.models`, split from
``network_records`` by the size alarm): the system status Network Shield reads, and which programs talk to the
internet now. Import them from ``engine.models``.
"""

from __future__ import annotations

from dataclasses import dataclass

from .choices import one_of


@dataclass(frozen=True)
class DiskUse:
    """One mounted disk: where it is mounted and how full it is (percent)."""

    mount: str
    percent: float = 0.0


@dataclass(frozen=True)
class SystemStatus:
    """The machine now: CPU and memory use (percent), its disks, and how long it has been up (seconds)."""

    taken_at: float = 0.0
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    disks: tuple[DiskUse, ...] = ()
    uptime_seconds: float = 0.0


@dataclass(frozen=True)
class AppConnection:
    """One open connection of a program: ``local`` for this machine talking to itself (127.0.0.0/8, ::1); the remote
    address and port; ``in`` when the remote side opened it; ``threat`` names the verified graph's listing of the remote
    address ("" none)."""

    remote_ip: str
    remote_port: int = 0
    direction: str = one_of("out", "in", default="out")
    local: bool = False
    threat: str = ""


@dataclass(frozen=True)
class AppTraffic:
    """One program with open connections: its name, the AI agent it belongs to ("" none) and its connections."""

    name: str
    agent: str = ""
    connections: tuple[AppConnection, ...] = ()


@dataclass(frozen=True)
class NetworkTraffic:
    """Which programs talk to the internet now: bytes per second in and out (internet, then loopback) and each
    program. ``available`` False with ``reason`` when the system can not be read (then nothing else is filled)."""

    taken_at: float = 0.0
    available: bool = True
    reason: str = ""
    rate_in: int = 0
    rate_out: int = 0
    local_rate_in: int = 0
    local_rate_out: int = 0
    apps: tuple[AppTraffic, ...] = ()


__all__ = ["AppConnection", "AppTraffic", "DiskUse", "NetworkTraffic", "SystemStatus"]
