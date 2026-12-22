"""The engine's permissions, asks and held changes: each capability's setting, an agent's ask and the person's answer,
and the changes waiting for the person (``shields`` front, ``approvals``).

Usage::

    permissions(agent="codex")                              # -> tuple[models.Permission]
    set_permission(models.PermissionChange(...))            # -> changes.Outcome (value: tuple[models.Permission])
    asks(agent=None); ask(models.AskRequest(...), agent="codex", pid=4242)   # -> tuple[models.Ask] / models.Ask
    answer_ask("r-1", models.AskAnswer(answer="once"))      # -> changes.Outcome (value: models.Ask)
    approvals_waiting(); approval("a1b2…")                  # -> tuple[models.Approval] / models.Approval

A loosening (a capability allowed, an ask answered once or always) goes through :func:`changes.through_approvals`:
judged and held as the dashboard's gate holds the same change on its File Shield route. ``deny`` maps to the
shield's ``keep-blocked`` and applies at once.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

from . import models
from .changes import Outcome, approval_record, through_approvals

FILES = "file-shield"
PERMISSION_SET_ROUTE = f"/api/shields/{FILES}/api/permission-set"
PERMISSION_ANSWER_ROUTE = f"/api/shields/{FILES}/api/permission-answer"
#: The public answer to an ask, as the shield's choice (``always`` keeps its meaning: this agent in this project).
CHOICES = {"once": "once", "always": "always", "deny": "keep-blocked"}


class NotAsked(Exception):
    """The capability is not on "ask" for this agent (it is allowed, or blocked): nobody was asked."""


def permissions(agent: Optional[str] = None) -> tuple[models.Permission, ...]:
    from .. import shields
    view = shields.permissions_view(agent=agent) or {}
    return tuple(models.Permission(capability=str(row["id"]), mode=str(row["mode"]), agent=agent)
                 for row in view.get("permissions") or ())


def set_permission(change: models.PermissionChange) -> Outcome:
    from .. import shields
    payload: dict[str, Any] = {"permission": change.capability, "mode": change.mode}
    if change.agents:
        payload["agents"] = list(change.agents)
    if change.project:
        payload["project"] = change.project

    def apply() -> tuple[models.Permission, ...]:
        shields.set_permission(payload)
        return tuple(models.Permission(capability=change.capability, mode=change.mode, agent=agent,
                                       project=change.project) for agent in (change.agents or (None,)))
    return through_approvals(PERMISSION_SET_ROUTE, payload, apply)


def _ask(row: Mapping[str, Any], state: str = "waiting") -> models.Ask:
    return models.Ask(id=str(row["id"]), agent=str(row.get("agent") or ""), capability=str(row["permission"]),
                      what=str(row.get("what") or ""), state=state, asked_at=float(row.get("created") or 0),
                      detail=str(row.get("text") or ""))


def _open_rows() -> list[Mapping[str, Any]]:
    from .. import shields
    return list((shields.permission_requests() or {}).get("requests") or ())


def asks(agent: Optional[str] = None, instance: str = "") -> tuple[models.Ask, ...]:
    """The open asks; an *agent*: only its own INSTANCE's (Sara's U1), none when its instance can not be told."""
    return tuple(_ask(row) for row in _open_rows()
                 if agent is None or (bool(instance) and row.get("agent") == agent and row.get("instance") == instance))


def ask(request: models.AskRequest, *, agent: str, pid: int, instance: str = "") -> models.Ask:
    """Open *agent*'s ask (its process *pid* and its *instance* named from the connection, never from the request).
    Raises :class:`NotAsked` when the capability is not on "ask" for it."""
    from .. import shields
    row = shields.request_permission(request.capability, agent=agent, what=request.what, pid=pid, instance=instance)
    if row is None:
        raise NotAsked(request.capability)
    return _ask(row)


def answer_ask(ask_id: str, answer: models.AskAnswer) -> Optional[Outcome]:
    """The person's *answer* to ask *ask_id*; None when no such ask is open."""
    from .. import shields
    row = next((each for each in _open_rows() if each.get("id") == ask_id), None)
    if row is None:
        return None
    payload = {"id": ask_id, "choice": CHOICES[answer.answer]}

    def apply() -> models.Ask:
        shields.answer_permission(payload)
        return _ask(row, "denied" if answer.answer == "deny" else "allowed")
    return through_approvals(PERMISSION_ANSWER_ROUTE, payload, apply)


def approvals_waiting() -> tuple[models.Approval, ...]:
    from .. import approvals
    return tuple(approval_record(held) for held in approvals.STORE.waiting())


def approval(approval_id: str) -> Optional[models.Approval]:
    """One held change: waiting or approved while it is held; denied when the person refused it; expired otherwise
    (it expired, or was used — the store keeps no record of an id it never held, so that reads expired too). None
    for an empty id."""
    from .. import approvals
    held = approvals.STORE.get(approval_id)
    if held is not None:
        return approval_record(held)
    if approvals.STORE.denied(approval_id):
        return models.Approval(id=approval_id, state="denied")
    return models.Approval(id=approval_id, state="expired") if approval_id else None


class NotConfirmable(Exception):
    """The held change can not be confirmed from the terminal now (the words say why)."""


def challenge(approval_id: str) -> models.ApprovalChallenge:
    """``blackbox approve``'s first step for *approval_id* (``Approvals.challenge``: claims its one prompt). Raises
    :class:`NotConfirmable` when two apps contest a pairing, or there is nothing to confirm."""
    from .. import approvals
    if approvals.STORE.contested(approval_id):
        raise NotConfirmable("two different apps ask to pair: neither can be confirmed")
    nonce = approvals.STORE.challenge(approval_id)
    if nonce is None:
        raise NotConfirmable("nothing to confirm (unknown, expired or already asked)")
    return models.ApprovalChallenge(nonce=nonce, folder=str(approvals.terminal.ROOT_FOLDER))


def confirm(approval_id: str) -> Optional[models.Approval]:
    """Its second step: the change approved only when root wrote the challenge (``terminal.proved``); None when not."""
    from .. import approvals
    folder = approvals.terminal.ROOT_FOLDER
    if not approvals.STORE.confirm_from_terminal(approval_id, lambda rid, nonce: approvals.terminal.proved(folder, rid, nonce)):
        return None
    return approval(approval_id)


__all__ = [
    "CHOICES",
    "NotAsked",
    "NotConfirmable",
    "answer_ask",
    "approval",
    "approvals_waiting",
    "ask",
    "asks",
    "challenge",
    "confirm",
    "permissions",
    "set_permission",
]
