"""How the engine applies a change that may turn protection down: the same decision as the dashboard's gate
(``approvals.decide``, one store: ``approvals.STORE``), so the person confirms a held v1 change in the same dialogs, and
the same change sent again once they said yes applies once.

Usage::

    outcome = through_approvals("/api/shields/file-shield/api/permission-set", payload, lambda: shields.set_permission(payload))
    outcome.value        # the applied answer (None when it did not apply)
    outcome.approval     # models.Approval when it is held for the person (the handler answers 428)
    outcome.problems     # why it is refused (400); outcome.too_long: more than the person can be shown (413)

*route* is the dashboard route the change is judged as (``approvals.gated`` names them), *payload* its body. WHY the
dashboard's route: the judge knows each change by it, and an approval binds that route and these exact bytes — so a
change held from v1 can be confirmed from the dashboard page or a companion app, and nothing held for one change
applies another. The bytes are the payload's canonical JSON (sorted keys), so the same change sent again binds the
same approval.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Optional

from . import models


@dataclass(frozen=True)
class Outcome:
    """What became of one change (module doc)."""

    value: Any = None
    approval: Optional[models.Approval] = None
    problems: tuple[str, ...] = ()
    too_long: bool = False


def canonical_body(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def approval_record(held: Any, *, denied: bool = False) -> models.Approval:
    """A held change as the public record: its reasons as the summary, waiting or approved, and when it expires."""
    from .. import approvals
    state = "denied" if denied else "approved" if held.approved_at is not None else "waiting"
    reasons = tuple(str(reason) for reason in held.reasons)
    return models.Approval(id=held.id, summary="; ".join(reasons), state=state, reasons=reasons,
                           expires_at=float(held.created) + approvals.APPROVAL_TTL_SECONDS,
                           route=held.route, body_sha256=held.body_sha256)


def through_approvals(route: str, payload: Any, apply: Callable[[], Any]) -> Outcome:
    from .. import approvals, attach, shields
    with shields.one_resolution(), attach.one_discovery():
        decision = approvals.decide(route, payload, canonical_body(payload), approvals.STORE, approvals.Current.read())
        if decision.outcome == approvals.decision.REFUSED:
            return Outcome(problems=decision.problems)
        if decision.outcome == approvals.decision.TOO_LONG:
            return Outcome(too_long=True)
        if decision.outcome == approvals.decision.HELD:
            return Outcome(approval=approval_record(decision.held))
        return Outcome(value=apply())


__all__ = ["Outcome", "approval_record", "canonical_body", "through_approvals"]
