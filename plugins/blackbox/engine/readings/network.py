"""Network Shield's machine and traffic readings as public records (``engine.network`` reads them through
``engine.readings``): the system status, the traffic, the Exposure view and the Posture view. Moved out of
``engine/readings`` by the size alarm; ``engine.readings`` re-exports every one, so callers use it as before.

Usage::

    readings.system_record(view)     # -> models.SystemStatus      (Network Shield's system reading)
    readings.traffic_record(view)    # -> models.NetworkTraffic    (its connections reading)
    readings.exposure_record(view)   # -> models.ExposureView;  readings.posture_record(view) -> models.PostureView
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

from .. import models


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _numbers(value: Any) -> tuple[float, ...]:
    return tuple(float(each) for each in _list(value) if isinstance(each, (int, float)) and not isinstance(each, bool))


def _memory(found: Mapping[str, Any]) -> models.MemoryUse:
    swap = _map(found.get("swap"))
    return models.MemoryUse(**{name: int(found.get(name) or 0) for name in
                               ("total", "available", "used", "wired", "active", "inactive", "free")},
                            swap_total=int(swap.get("total") or 0), swap_used=int(swap.get("used") or 0),
                            swap_percent=float(swap.get("percent") or 0))


_INTERFACE_COUNTS = ("speed_mbps", "bytes_in", "bytes_out", "packets_in", "packets_out", "errors", "drops", "rate_in",
                     "rate_out")


def _battery(value: Any) -> Optional[models.Battery]:
    if not isinstance(value, Mapping):
        return None   # a machine with no battery
    left = value.get("seconds_left")
    return models.Battery(percent=float(value.get("percent") or 0), plugged=bool(value.get("plugged")),
                          seconds_left=int(left) if isinstance(left, (int, float)) and not isinstance(left, bool) else None)


def system_record(view: Mapping[str, Any]) -> models.SystemStatus:
    """Network Shield's system reading as the public record (the page's and the companion app's System screen)."""
    cpu, disk_io = _map(view.get("cpu")), _map(view.get("disk_io"))
    return models.SystemStatus(
        taken_at=float(view.get("taken_at") or 0), cpu_percent=float(cpu.get("percent") or 0),
        memory_percent=float(_map(view.get("memory")).get("percent") or 0),
        disks=tuple(models.DiskUse(mount=str(disk.get("mount") or ""), percent=float(disk.get("percent") or 0),
                                   total=int(disk.get("total") or 0), used=int(disk.get("used") or 0),
                                   free=int(disk.get("free") or 0))
                    for disk in map(_map, _list(view.get("disks")))),
        uptime_seconds=float(view.get("uptime_seconds") or 0), cpu_cores=_numbers(cpu.get("cores")),
        cpu_load=_numbers(cpu.get("load")), cpu_logical=int(cpu.get("logical") or 0),
        cpu_physical=int(cpu.get("physical") or 0), memory=_memory(_map(view.get("memory"))),
        disk_read_rate=int(disk_io.get("read") or 0), disk_write_rate=int(disk_io.get("write") or 0),
        interfaces=tuple(models.NetworkInterface(name=str(row.get("name") or ""), up=bool(row.get("up")),
                                                 loopback=bool(row.get("loopback")),
                                                 **{name: int(row.get(name) or 0) for name in _INTERFACE_COUNTS})
                         for row in map(_map, _list(view.get("interfaces")))),
        processes=int(view.get("processes") or 0), battery=_battery(view.get("battery")))


def _connection(row: Mapping[str, Any]) -> models.AppConnection:
    return models.AppConnection(remote_ip=str(row.get("remote_ip") or ""), remote_port=int(row.get("remote_port") or 0),
                                direction="in" if row.get("direction") == "in" else "out", local=bool(row.get("local")),
                                threat=str(row.get("threat") or ""), protocol=str(row.get("protocol") or ""),
                                **{name: int(row.get(name) or 0) for name in _RATES},
                                dropped=bool(row.get("dropped")), cut=bool(row.get("cut")))


#: The byte counts and per-second rates a program and a connection both carry.
_RATES = ("bytes_in", "bytes_out", "rate_in", "rate_out")


def traffic_record(view: Mapping[str, Any]) -> models.NetworkTraffic:
    """Network Shield's connections reading as the public record: each program and its connections."""
    if not view.get("available", True):
        return models.NetworkTraffic(taken_at=float(view.get("taken_at") or 0), available=False,
                                     reason=str(view.get("reason") or ""))
    apps = tuple(models.AppTraffic(name=str(row.get("name") or ""), agent=str(row.get("agent") or ""),
                                   connections=tuple(_connection(_map(one)) for one in _list(row.get("connections"))),
                                   pid=int(row.get("pid") or 0), blackbox=bool(row.get("blackbox")),
                                   **{name: int(row.get(name) or 0) for name in (*_RATES, "local_rate_in", "local_rate_out")})
                 for row in map(_map, _list(view.get("processes"))))
    return models.NetworkTraffic(taken_at=float(view.get("taken_at") or 0), rate_in=int(view.get("rate_in") or 0),
                                 rate_out=int(view.get("rate_out") or 0), local_rate_in=int(view.get("local_rate_in") or 0),
                                 local_rate_out=int(view.get("local_rate_out") or 0), apps=apps,
                                 threats=int(view.get("threats") or 0))


def _when(value: Any) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and value else None


def _signature(found: Any) -> Optional[models.ProgramSignature]:
    if not isinstance(found, Mapping):
        return None
    return models.ProgramSignature(kind=str(found.get("kind") or ""), notarised=bool(found.get("notarised")),
                                   **{name: str(found.get(name) or "") for name in
                                      ("signer", "team", "bundle_id", "app_name", "version")})


def _risk(value: Any) -> str:
    return value if value in models.RISKS else "checking"


def _tamper(found: Any) -> Optional[models.TamperStatus]:
    if not isinstance(found, Mapping):
        return None
    flags = {name: found.get(name) if isinstance(found.get(name), bool) else None for name in ("dns_shield", "dns_ok", "guard")}
    return models.TamperStatus(checked=bool(found.get("checked")), **flags, dns_servers=tuple(str(each) for each in _list(found.get("dns_servers"))),
                               proxy=tuple(str(each) for each in _list(found.get("proxy"))),
                               vpn_count=int(found.get("vpn_count") or 0), firewall=str(found.get("firewall") or ""))


def exposure_record(view: Mapping[str, Any]) -> models.ExposureView:
    """Network Shield's Exposure view as the public record (the companion app's Exposure screen)."""
    listeners = tuple(models.ExposedListener(
        protocol=str(row.get("protocol") or ""), address=str(row.get("address") or ""), port=int(row.get("port") or 0),
        program=str(row.get("program") or ""), pid=int(row.get("pid") or 0), service=str(row.get("service") or ""),
        risk=_risk(row.get("risk")), why=str(row.get("why") or ""), signature=_signature(row.get("signature")),
        first_seen=_when(row.get("first_seen")), own=bool(row.get("own")), claims_own=bool(row.get("claims_own")))
        for row in map(_map, _list(view.get("listeners"))))
    startup = tuple(models.StartupItem(
        kind=str(row.get("kind") or ""), kind_name=str(row.get("kind_name") or ""), id=str(row.get("id") or ""),
        label=str(row.get("label") or ""), program=str(row.get("program") or ""), risk=_risk(row.get("risk")),
        why=str(row.get("why") or ""), signature=_signature(row.get("signature")), added_at=_when(row.get("added_at")),
        own=bool(row.get("own")), claims_own=bool(row.get("claims_own")))
        for row in map(_map, _list(view.get("startup"))))
    return models.ExposureView(watching=bool(view.get("watching")), updated_at=_when(view.get("updated_at")),
                               listeners=listeners, startup=startup, tamper=_tamper(view.get("tamper")))


#: A posture check's statuses (the records' own words); anything else reads as unknown.
_CHECK_STATUSES = ("ok", "warn", "bad", "unknown")


def posture_record(view: Mapping[str, Any]) -> models.PostureView:
    """Network Shield's Posture view as the public record (the companion app's Posture screen)."""
    score = view.get("score")
    return models.PostureView(
        watching=bool(view.get("watching")), checked=bool(view.get("checked")), updated_at=_when(view.get("updated_at")),
        score=int(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None,
        checks=tuple(models.PostureCheck(
            id=str(row.get("id") or ""), status=row.get("status") if row.get("status") in _CHECK_STATUSES else "unknown",
            weight=int(row.get("weight") or 0),
            **{name: str(row.get(name) or "") for name in ("title", "why", "fix", "settings", "detail")})
            for row in map(_map, _list(view.get("checks")))),
        wanted=tuple(str(each) for each in _list(view.get("wanted"))),
        applied=tuple(str(each) for each in _list(view.get("applied"))))


__all__ = ["exposure_record", "posture_record", "system_record", "traffic_record"]
