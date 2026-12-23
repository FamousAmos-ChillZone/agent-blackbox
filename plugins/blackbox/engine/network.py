"""The engine's Network Shield page entries (engine SDK A4, design §20; DEC-298): the page's reads as the public
records, and its writes through the approval gate. ``Engine.network`` is this module.

Usage::

    engine.network.system(); engine.network.traffic(); engine.network.ssh()
    engine.network.lists(); engine.network.remote()
    engine.network.end_session(models.SessionEnd(session_id)); engine.network.block_address(models.AddressBlock(ip))
    outcome = engine.network.unblock("203.0.113.9")     # an Outcome: applied, or held for the person (428)

Each read is exactly the Network Shield endpoint the page calls (``shields.front.network_read``), its answer read into
a record here — keeping what the page shows, never a key's public text, a file path, a pid or a command. Each write is
judged by Network Shield's own rule of what turns protection down (``approvals.decide`` → the shield's judges), so
approving a key, lowering SSH access, lifting a freeze, accepting a list's new size, unlocking remote access, switching
the automatic block off and unblocking an address wait for the person; the rest apply at once. The owner's freeze
(``freeze_machine``) is always the trusted level, which the person can lift themselves: a full freeze, which only the
organisation can lift, is never a client's. A refusal is Network Shield's own (``ShieldApiError``), its words kept.
"""

from __future__ import annotations

from typing import Any, Callable, Mapping, Optional

from . import models
from .changes import Outcome, through_approvals

#: The dashboard route each write is judged as (the approval gate's key for Network Shield's judges).
NETWORK_API = "/api/shields/network-shield/api/"


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _read(name: str) -> Mapping[str, Any]:
    from .. import shields
    return _map(shields.front.network_read(name))


# -- the reads ------------------------------------------------------------------------------------------------------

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


def system() -> models.SystemStatus:
    view = _read("system")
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


def traffic() -> models.NetworkTraffic:
    view = _read("connections")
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


def freeze_record(view: Mapping[str, Any]) -> models.FreezeStatus:
    """A freeze as the shield's ``FreezeState`` gives it (only a frozen machine has a since, a reason, a level)."""
    frozen = bool(view.get("frozen"))
    return models.FreezeStatus(frozen=frozen, since=float(view.get("since") or 0) or None if frozen else None,
                               reason=str(view.get("reason") or "") if frozen else "",
                               level=str(view.get("level") or "") if frozen else "",
                               organisation=str(view.get("organisation") or "") if frozen else "",
                               in_effect=bool(view.get("in_effect")) if frozen else False,
                               auto_release_at=float(view.get("auto_release_at") or 0) or None if frozen else None)


def _approved(value: Any) -> Optional[bool]:
    return value if isinstance(value, bool) else None


def ssh_record(view: Mapping[str, Any]) -> models.SshAccessStatus:
    """The SSH access view. *enabled*: the helper reports SSH control in effect now (LES-166: measured, never the saved
    setting); *sessions*: live sessions into this machine; *keys_waiting*: keys that can log in and are not approved."""
    control, inventory, org = _map(view.get("control")), _map(view.get("inventory")), view.get("organisation")
    keys = tuple(models.SshKey(user=str(key.get("user") or ""), fingerprint=str(key.get("fingerprint") or ""),
                               key_type=str(key.get("key_type") or ""), comment=str(key.get("comment") or ""),
                               approved=bool(key.get("approved")), cert_authority=bool(key.get("cert_authority")),
                               file=str(key.get("file") or ""))
                 for key in map(_map, _list(inventory.get("keys"))))
    logins = tuple(models.SshLogin(direction="out" if row.get("direction") == "out" else "in",
                                   remote_ip=str(row.get("remote_ip") or ""), user=str(row.get("user") or ""),
                                   program=str(row.get("program") or ""), method=str(row.get("method") or ""),
                                   approved=_approved(row.get("approved")), remote_port=int(row.get("remote_port") or 0),
                                   local_port=int(row.get("local_port") or 0), pid=int(row.get("pid") or 0),
                                   started=float(row.get("started") or 0), fingerprint=str(row.get("fingerprint") or ""))
                   for row in map(_map, _list(view.get("sessions"))))
    approved = tuple(models.SshApproval(fingerprint=str(row.get("fingerprint") or ""),
                                        kind="authority" if row.get("kind") == "authority" else "key",
                                        users=tuple(str(user) for user in _list(row.get("users"))),
                                        label=str(row.get("label") or ""),
                                        origin="organisation" if row.get("origin") == "organisation" else "local")
                     for row in map(_map, _list(view.get("approved"))))   # never the key's public text
    return models.SshAccessStatus(
        enabled=bool(control.get("fresh")), sessions=sum(1 for login in logins if login.direction == "in"),
        keys_waiting=sum(1 for key in keys if not key.approved),
        level=str(view.get("level") or ""), effective_level=str(view.get("effective_level") or ""),
        levels=tuple(str(level) for level in _list(view.get("levels"))),
        organisation=models.SshOrganisation(name=str(_map(org).get("name") or ""), level=_map(org).get("level") or None,
                                            local_entries_allowed=bool(_map(org).get("local_entries_allowed")))
        if isinstance(org, Mapping) else None,
        refused=str(view.get("refused") or ""),
        control=models.SshControl(supported=bool(control.get("supported")), error=str(control.get("error") or ""),
                                  in_effect=_approved(control.get("in_effect")), fresh=bool(control.get("fresh"))),
        keys_complete=bool(inventory.get("complete", True)), keys_reason=str(inventory.get("reason") or ""),
        keys_read_at=float(inventory.get("read_at") or 0) or None, keys=keys, approved=approved,
        own_approvals=tuple(str(entry.get("fingerprint") or "") for entry in map(_map, _list(view.get("local")))),
        unreadable=tuple(models.SshUnreadable(shown=str(row.get("shown") or ""), why=str(row.get("why") or ""),
                                              text=str(row.get("text") or ""))
                         for row in map(_map, _list(view.get("unreadable")))),
        logins=logins,
        recent=tuple(models.SshNote(at=float(row.get("ts") or 0), text=str(row.get("text") or ""),
                                    kind=str(row.get("kind") or "")) for row in map(_map, _list(view.get("events")))),
        freeze=freeze_record(_map(view.get("freeze"))) if isinstance(view.get("freeze"), Mapping) else None)


def ssh() -> models.SshAccessStatus:
    from .. import shields
    return ssh_record(_map(shields.ssh_status()))


def freeze() -> models.FreezeStatus:
    from .. import shields
    return freeze_record(_map(shields.freeze_status()))


def _lists(found: Any) -> tuple[models.PublicList, ...]:
    return tuple(models.PublicList(id=str(row.get("id") or ""), name=str(row.get("name") or ""),
                                   names=int(row.get("names") or 0), problem=str(row.get("problem") or ""),
                                   refused=bool(row.get("refused")), copy_date=str(row.get("copy_date") or ""))
                 for row in map(_map, _list(found)))


def lists() -> tuple[models.PublicList, ...]:
    from .. import shields
    return _lists(shields.front.network_read("lists"))


def _brute_force(value: Any) -> models.BruteForce:
    found = _map(value)
    return models.BruteForce(enabled=bool(found.get("enabled")), failures=int(found.get("failures") or 0),
                             window_minutes=int(found.get("window_minutes") or 0),
                             block_minutes=int(found.get("block_minutes") or 0))


def _blocked(value: Any) -> tuple[models.BlockedAddress, ...]:
    return tuple(models.BlockedAddress(ip=str(row.get("ip") or ""), reason=str(row.get("reason") or ""),
                                       until=float(row.get("until") or 0)) for row in map(_map, _list(value)))


def _session(row: Mapping[str, Any]) -> models.RemoteSession:
    """A live session as the page shows it; its processes by name and executable path only (never arguments)."""
    who = _map(row.get("who"))
    return models.RemoteSession(
        id=str(row.get("id") or ""), how=str(row.get("how") or ""), how_label=str(row.get("how_label") or ""),
        method=str(row.get("method") or ""), fingerprint=str(row.get("fingerprint") or ""), user=str(row.get("user") or ""),
        remote_ip=str(row.get("remote_ip") or ""), remote_port=int(row.get("remote_port") or 0),
        local_port=int(row.get("local_port") or 0), pid=int(row.get("pid") or 0), started=float(row.get("started") or 0),
        duration=int(row.get("duration") or 0),
        who=models.RemoteWho(ip=str(who.get("ip") or ""), tailscale_name=str(who.get("tailscale_name") or ""),
                             host=str(who.get("host") or "")) if who else None,
        processes=tuple(models.RemoteProcess(pid=int(one.get("pid") or 0), name=str(one.get("name") or ""),
                                             path=str(one.get("path") or "")) for one in map(_map, _list(row.get("processes")))))


def _tools(found: Any, kind: str) -> tuple[models.RemoteTool, ...]:
    return tuple(models.RemoteTool(id=str(row.get("id") or ""), name=str(row.get("name") or ""), kind=kind,
                                   pids=tuple(int(pid) for pid in _list(row.get("pids")) if isinstance(pid, int)),
                                   active=bool(row.get("active")),
                                   ports=tuple(int(port) for port in _list(row.get("ports")) if isinstance(port, int)))
                 for row in map(_map, _list(found)))


#: A remote alert's severities (the records' own words); anything else reads as info.
_SEVERITIES = ("info", "low", "medium", "high", "critical")


def _remote_live(view: Mapping[str, Any]) -> dict[str, Any]:
    """The remote view's live parts: sessions, alerts, the failed-login timeline, services, apps and tunnels."""
    labels, services = _map(view.get("service_labels")), _map(view.get("services"))
    return {
        "sessions": tuple(_session(row) for row in map(_map, _list(view.get("sessions")))),
        "recent": tuple(models.RemoteAlert(kind=str(row.get("kind") or ""), at=float(row.get("ts") or 0),
                                           severity=row.get("severity") if row.get("severity") in _SEVERITIES else "info",
                                           text=str(row.get("text") or ""), remote_ip=str(row.get("remote_ip") or ""))
                        for row in map(_map, _list(view.get("recent")))),
        "failed_timeline": tuple(int(count) for count in _list(view.get("failed_timeline")) if isinstance(count, int)),
        "services": tuple(models.RemoteService(id=str(name), label=str(labels.get(name) or name), on=bool(on))
                          for name, on in services.items()),
        "apps": _tools(view.get("apps"), "app"), "tunnels": _tools(view.get("tunnels"), "tunnel")}


def remote() -> models.RemoteAccess:
    view = _read("remote-access")
    auto = _map(view.get("auto_block"))
    return models.RemoteAccess(
        watching=bool(view.get("watching")), lock=bool(view.get("lock")), lock_active=bool(view.get("lock_active")),
        brute_force=_brute_force(view.get("brute_force")),
        auto_block=models.AutoBlock(in_force=bool(auto.get("in_force")), because=str(auto.get("because") or "")),
        blocked=_blocked(view.get("blocked")),
        failed_logins=tuple(models.FailedLogin(ip=str(row.get("ip") or ""), count=int(row.get("count") or 0),
                                               users=tuple(str(user) for user in _list(row.get("users"))),
                                               last=float(row.get("last") or 0))
                            for row in map(_map, _list(view.get("failed_logins")))),
        **_remote_live(view))


def _remote_lock(answer: Any) -> models.RemoteLock:
    found = _map(answer)
    return models.RemoteLock(lock=bool(found.get("lock")), brute_force=_brute_force(found.get("brute_force")),
                             blocked=_blocked(found.get("blocked")))


# -- the writes (each through the approval gate) ----------------------------------------------------------------------

def _write(name: str, body: dict, read: Callable[[Any], Any]) -> Outcome:
    """Apply Network Shield write *name* with *body* once the approval gate lets it (an approval never binds a field
    the shield keeps out of it, such as a release code: ``approvals.decide``)."""
    def apply() -> Any:
        from .. import shields
        return read(shields.front.network_write(name, body))
    return through_approvals(NETWORK_API + name, body, apply)


def ssh_settings(change: models.SshSettingsChange) -> Outcome:
    body: dict = {}
    if change.level is not None:
        body["level"] = change.level
    if change.remove_unreadable:
        body["remove_unreadable"] = list(change.remove_unreadable)
    return _write("ssh-settings", body, lambda view: ssh_record(_map(view)))


def approve_key(change: models.SshKeyApproval) -> Outcome:
    body = {"fingerprint": change.fingerprint, "users": list(change.users), **({"label": change.label} if change.label else {})}
    return _write("ssh-key-approve", body, lambda view: ssh_record(_map(view)))


def unapprove_key(change: models.SshKeyChoice) -> Outcome:
    return _write("ssh-key-unapprove", {"fingerprint": change.fingerprint}, lambda view: ssh_record(_map(view)))


def remove_key(change: models.SshKeyRemoval) -> Outcome:
    return _write("ssh-key-remove", {"user": change.user, "fingerprint": change.fingerprint},
                  lambda answer: models.SshKeyRemovalRequested(requested=bool(_map(answer).get("requested"))))


#: The one freeze level a client asks for. WHY: a full freeze cuts this machine off until the organisation's release
#: code or key lifts it; a client that started one could lock the person out of their own machine.
CLIENT_FREEZE_LEVEL = "trusted"


def freeze_machine(change: models.Freeze) -> Outcome:
    """Freeze this machine now at the trusted level (tightening: it applies at once, never held)."""
    body = {"level": CLIENT_FREEZE_LEVEL, "reason": change.reason, "auto_release_seconds": change.auto_release_seconds}
    return _write("freeze", body, lambda state: freeze_record(_map(state)))


def unfreeze(change: models.Unfreeze) -> Outcome:
    """Lift the freeze: the person's own yes (``local``), the organisation's release code (``code``) or its signed
    release (``organisation``: the signature and what it is bound to). Lifting a freeze in force waits for the person;
    the approval binds the way it is lifted and never keeps the release code (the shield checks the code on apply)."""
    if change.by not in ("local", "code", "organisation"):
        raise ValueError("by is local, code or organisation")
    body: dict = {"by": change.by}
    if change.by == "code":
        body["release_code"] = change.release_code
    elif change.by == "organisation":
        body.update(signature_hex=change.signature_hex, command_id=change.command_id, expires_at=change.expires_at,
                    machine_id=change.machine_id)
    return _write("unfreeze", body, lambda state: freeze_record(_map(state)))


def accept_list_size(change: models.ListSizeAcceptance) -> Outcome:
    return _write("list-accept-size", {"list": change.list}, _lists)


def remote_settings(change: models.RemoteSettingsChange) -> Outcome:
    body: dict = {}
    if change.lock is not None:
        body["lock"] = change.lock
    rules = {key: value for key, value in (("enabled", change.brute_force_enabled), ("failures", change.brute_force_failures),
                                           ("window_minutes", change.brute_force_window_minutes),
                                           ("block_minutes", change.brute_force_block_minutes)) if value is not None}
    if rules:
        body["brute_force"] = rules   # the shield's own body: it merges, checks each range and judges looser rules
    return _write("remote-settings", body, _remote_lock)


def end_session(change: models.SessionEnd) -> Outcome:
    """Ask the system protection helper to end a live remote session (it only protects more: applies at once; a
    session that already ended is the shield's own 404)."""
    return _write("end-session", {"session_id": change.session_id},
                  lambda answer: models.SessionEndRequested(requested=bool(_map(answer).get("requested")),
                                                            session_id=str(_map(answer).get("session_id") or "")))


def block_address(change: models.AddressBlock) -> Outcome:
    """Refuse an address inbound for some minutes (it only protects more: applies at once)."""
    return _write("block-address", {"ip": change.ip, "minutes": change.minutes}, _remote_lock)


def unblock(change: models.AddressUnblock) -> Outcome:
    return _write("unblock-address", {"ip": change.ip}, _remote_lock)


__all__ = ["CLIENT_FREEZE_LEVEL", "NETWORK_API", "accept_list_size", "approve_key", "block_address", "end_session",
           "freeze", "freeze_machine",
           "freeze_record", "lists", "remote", "remote_settings", "remove_key", "ssh", "ssh_record", "ssh_settings",
           "system", "traffic", "unapprove_key", "unblock", "unfreeze"]
