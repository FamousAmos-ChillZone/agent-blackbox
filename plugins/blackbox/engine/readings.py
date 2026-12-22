"""How the engine's reads map each package's own answer onto a public record (``engine.models``): the agents, the
shields, SSH access and the freeze, a threat match. A mapper reads only the fields it names, so a package can add
fields without changing the public API.

Usage::

    agent_record(attach_row)                    # -> models.Agent (its id: agent_id(kind, target))
    shield_record(shield_status, name)          # -> models.ShieldStatus
    ssh_record(ssh_access_view)                 # -> models.SshAccessStatus
    freeze_record(freeze_view)                  # -> models.FreezeStatus
    threat_record(ruleset_value_lookup)         # -> models.ThreatMatch
"""

from __future__ import annotations

import hashlib
from typing import Any, Mapping

from . import models

#: The kinds attach lists, as a person reads them.
AGENT_NAMES = {"hermes": "Hermes", "openclaw": "OpenClaw"}


def agent_id(kind: str, target: str) -> str:
    """A stable id for one agent target, safe in a URL path (the target is a folder): ``<kind>`` alone when it has
    no target, else ``<kind>-<12 hex of the folder's SHA-256>``."""
    return f"{kind}-{hashlib.sha256(target.encode('utf-8')).hexdigest()[:12]}" if target else kind


def agent_record(row: Mapping[str, Any]) -> models.Agent:
    kind, target = str(row.get("kind") or ""), str(row.get("target") or "")
    available = bool(row.get("available"))
    return models.Agent(id=agent_id(kind, target), name=AGENT_NAMES.get(kind, kind), installed=available,
                        protected=bool(row.get("protected")), custom=False, kind=kind, folder=target[:4096],
                        reason="" if available else str(row.get("disabled_reason") or "")[:500])


def custom_agent_record(name: str) -> models.Agent:
    """A developer's own agent bound by name (``custom_agents``): registered (``installed``), never ``protected`` —
    its checks are cooperative, not a boundary (S3); Blackbox's hooks and sandbox guard the rest."""
    return models.Agent(id=f"custom:{name}", name=name, installed=True, protected=False, custom=True, kind="custom")


def shield_record(status: Any, name: str) -> models.ShieldStatus:
    return models.ShieldStatus(id=status.shield_id, name=name, enabled=bool(status.mode.enabled),
                               blocking=bool(status.blocking))


def ssh_record(view: Mapping[str, Any]) -> models.SshAccessStatus:
    """*enabled*: the helper reports SSH control in effect now (LES-166: measured, never the saved setting);
    *sessions*: live sessions into this machine; *keys_waiting*: keys that can log in and are not approved."""
    control = view.get("control") or {}
    keys = (view.get("inventory") or {}).get("keys") or ()
    return models.SshAccessStatus(
        enabled=bool(control.get("fresh")),
        sessions=sum(1 for session in view.get("sessions") or () if session.get("direction") == "in"),
        keys_waiting=sum(1 for key in keys if not key.get("approved")))


def freeze_record(view: Mapping[str, Any]) -> models.FreezeStatus:
    frozen = bool(view.get("frozen"))
    return models.FreezeStatus(frozen=frozen, since=float(view.get("since") or 0) or None if frozen else None,
                               reason=str(view.get("reason") or "") if frozen else "")


def threat_record(found: Any) -> models.ThreatMatch:
    """A match names the rule's tier (verified or community), category, severity and title; a miss names none."""
    rule = found.rule or {}
    if not found.found:
        return models.ThreatMatch(value=found.value)
    tier = "community" if rule.get("source") == "community" or rule.get("tier") == "community" else "verified"
    return models.ThreatMatch(value=found.value, found=True, tier=tier, category=rule.get("category"),
                              severity=rule.get("severity"), title=rule.get("title") or rule.get("name"))


__all__ = ["AGENT_NAMES", "agent_id", "agent_record", "custom_agent_record", "freeze_record", "shield_record", "ssh_record", "threat_record"]
