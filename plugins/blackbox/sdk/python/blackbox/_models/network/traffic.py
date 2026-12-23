"""The engine SDK's traffic screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/network/traffic_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from ..._record import _Record


@dataclass(frozen=True)
class DiskUse(_Record):
    """One mounted disk: where it is mounted, how full it is (percent), and its size, used and free space (bytes)."""

    mount: str = ""  #: Where the disk is mounted, such as /.
    percent: float = 0.0  #: How full the disk is, in percent.
    total: int = 0  #: The disk's size, in bytes.
    used: int = 0  #: The space used on the disk, in bytes.
    free: int = 0  #: The space free on the disk, in bytes.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class MemoryUse(_Record):
    """Memory in detail (bytes): all of it, what is available, used, wired, active, inactive and free (0 where this system does not say), and swap: its size, what is used and that in percent."""

    total: int = 0  #: All the machine's memory, in bytes.
    available: int = 0  #: Memory available to programs without swapping, in bytes.
    used: int = 0  #: Memory in use, in bytes.
    wired: int = 0  #: Memory wired in place by the system, in bytes; 0 where this system does not say.
    active: int = 0  #: Memory recently used, in bytes; 0 where this system does not say.
    inactive: int = 0  #: Memory not recently used, in bytes; 0 where this system does not say.
    free: int = 0  #: Memory not used at all, in bytes.
    swap_total: int = 0  #: The size of swap space, in bytes.
    swap_used: int = 0  #: Swap space in use, in bytes.
    swap_percent: float = 0.0  #: Swap space in use, in percent.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NetworkInterface(_Record):
    """One network interface: its name, whether it is up, its speed (Mb/s, 0 unknown), whether it is the loopback, its bytes and packets in and out since boot, errors and drops, and its bytes per second now."""

    name: str = ""  #: The interface's system name, such as en0 or lo0.
    up: bool = False  #: Whether the interface is up.
    speed_mbps: int = 0  #: The interface's link speed in megabits per second; 0 when unknown.
    loopback: bool = False  #: Whether it is the loopback interface, this machine talking to itself.
    bytes_in: int = 0  #: Bytes received on this interface since the machine started.
    bytes_out: int = 0  #: Bytes sent on this interface since the machine started.
    packets_in: int = 0  #: Packets received on this interface since the machine started.
    packets_out: int = 0  #: Packets sent on this interface since the machine started.
    errors: int = 0  #: Receive and send errors on this interface since the machine started, a count.
    drops: int = 0  #: Packets dropped in and out on this interface since the machine started, a count.
    rate_in: int = 0  #: Bytes per second received since the previous reading; 0 on the first reading.
    rate_out: int = 0  #: Bytes per second sent since the previous reading; 0 on the first reading.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Battery(_Record):
    """The battery: how full (percent), whether it is plugged in, and the seconds left (None when it can not tell)."""

    percent: float = 0.0  #: How full the battery is, in percent.
    plugged: bool = False  #: Whether the machine is plugged in to power.
    seconds_left: Optional[int] = None  #: Seconds of battery left; null when the system can not tell (for example while charging).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SystemStatus(_Record):
    """The machine now: CPU use (percent; per core, the load averages, logical and physical cores), memory use (percent, and in detail), its disks, the disks' read and write bytes per second, the network interfaces, how many processes run, the battery (None without one), and how long it has been up (seconds)."""

    _NESTED: ClassVar[dict[str, type]] = {"disks": DiskUse, "memory": MemoryUse, "interfaces": NetworkInterface, "battery": Battery}

    taken_at: float = 0.0  #: When this reading was taken, in seconds since 1970.
    cpu_percent: float = 0.0  #: Total CPU use since the previous reading, in percent; 0 on a fresh engine's first reading.
    memory_percent: float = 0.0  #: Memory in use, in percent.
    disks: tuple[DiskUse, ...] = ()  #: The mounted disks shown: the system volume and, where there is one, the data volume.
    uptime_seconds: float = 0.0  #: How long the machine has been up, in seconds.
    cpu_cores: tuple[float, ...] = ()  #: Each logical core's use since the previous reading, in percent.
    cpu_load: tuple[float, ...] = ()  #: The system load averages over 1, 5 and 15 minutes; empty when the system does not give them.
    cpu_logical: int = 0  #: How many logical CPU cores the machine has.
    cpu_physical: int = 0  #: How many physical CPU cores the machine has; 0 when unknown.
    memory: MemoryUse = field(default_factory=MemoryUse)  #: Memory and swap use in detail.
    disk_read_rate: int = 0  #: Bytes per second read from disk since the previous reading.
    disk_write_rate: int = 0  #: Bytes per second written to disk since the previous reading.
    interfaces: tuple[NetworkInterface, ...] = ()  #: The network interfaces that are up or have carried traffic, busiest first and loopback last.
    processes: int = 0  #: How many processes are running.
    battery: Optional[Battery] = None  #: The battery; null when the machine has none.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AppConnection(_Record):
    """One open connection of a program: ``local`` for this machine talking to itself (127.0.0.0/8, ::1); the remote address and port; ``in`` when the remote side opened it; ``threat`` names the verified graph's listing of the remote address ("" none); its protocol, bytes and bytes per second; whether the Threat Firewall drops it (``dropped``) and whether the helper cut it in the last ten minutes (``cut``)."""

    remote_ip: str = ""  #: The address of the other end of the connection.
    remote_port: int = 0  #: The port of the other end of the connection.
    direction: Literal["out", "in"] | str = 'out'  #: Who opened the connection: out when this machine did, in when the remote side did.
    local: bool = False  #: Whether this is a loopback connection (127.0.0.0/8 or ::1), this machine talking to itself.
    threat: str = ''  #: The verified threat graph's listing of the remote address; "" when it is not listed.
    protocol: str = ''  #: The transport: tcp4, tcp6, udp4, udp6, or quic4 or quic6 for HTTP/3.
    bytes_in: int = 0  #: Bytes received on this connection so far.
    bytes_out: int = 0  #: Bytes sent on this connection so far.
    rate_in: int = 0  #: Bytes per second received since the previous reading; 0 for a new connection.
    rate_out: int = 0  #: Bytes per second sent since the previous reading; 0 for a new connection.
    dropped: bool = False  #: Whether the Threat Firewall is applied and drops traffic to this remote address.
    cut: bool = False  #: Whether the helper cut a connection to this remote address in the last ten minutes.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AppTraffic(_Record):
    """One program with open connections: its name, the AI agent it belongs to ("" none), its process, whether it is Blackbox's own, its bytes and bytes per second (internet; loopback apart), and its connections."""

    _NESTED: ClassVar[dict[str, type]] = {"connections": AppConnection}

    name: str = ""  #: The program's name.
    agent: str = ''  #: The AI agent the program belongs to, itself or a parent process; "" when none.
    connections: tuple[AppConnection, ...] = ()  #: The program's open connections.
    pid: int = 0  #: The program's process id.
    blackbox: bool = False  #: Whether this is one of Blackbox's own processes.
    bytes_in: int = 0  #: Internet bytes the program received since it started, loopback traffic left out.
    bytes_out: int = 0  #: Internet bytes the program sent since it started, loopback traffic left out.
    rate_in: int = 0  #: Internet bytes per second received since the previous reading.
    rate_out: int = 0  #: Internet bytes per second sent since the previous reading.
    local_rate_in: int = 0  #: Loopback bytes per second received since the previous reading.
    local_rate_out: int = 0  #: Loopback bytes per second sent since the previous reading.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NetworkTraffic(_Record):
    """Which programs talk to the internet now: bytes per second in and out (internet, then loopback), each program, and how many connections reach a listed address (``threats``). ``available`` False with ``reason`` when the system can not be read (then nothing else is filled)."""

    _NESTED: ClassVar[dict[str, type]] = {"apps": AppTraffic}

    taken_at: float = 0.0  #: When this reading was taken, in seconds since 1970.
    available: bool = True  #: Whether this system's traffic could be read; when false, only reason and taken_at are filled.
    reason: str = ''  #: Why the traffic could not be read; "" when it could.
    rate_in: int = 0  #: The whole machine's internet bytes per second received, loopback left out.
    rate_out: int = 0  #: The whole machine's internet bytes per second sent, loopback left out.
    local_rate_in: int = 0  #: The whole machine's loopback bytes per second received, never added to the internet rates.
    local_rate_out: int = 0  #: The whole machine's loopback bytes per second sent, never added to the internet rates.
    apps: tuple[AppTraffic, ...] = ()  #: Each program with open connections, AI agents' programs first, then the busiest.
    threats: int = 0  #: How many distinct remote addresses listed in the verified threat graph are connected now.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AppConnection", "AppTraffic", "Battery", "DiskUse", "MemoryUse", "NetworkInterface", "NetworkTraffic", "SystemStatus"]
