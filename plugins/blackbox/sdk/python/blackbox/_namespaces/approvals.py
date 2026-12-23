"""The held changes' namespace of a client (``bb.approvals``): what waits for the person, and ``blackbox approve``'s
two steps — split out of ``namespaces`` by the size alarm.

Usage::

    for held in bb.approvals.waiting():         # each change waiting for the person
        print(held.id, held.summary)
    step = bb.approvals.challenge(held.id)      # blackbox approve: root writes step.nonce into step.folder
    bb.approvals.confirm(held.id)               # approved only once root wrote it

Every call is the owner's.
"""

from __future__ import annotations

from .. import models
from ..namespaces import Page, _Namespace, _one


class Approvals(_Namespace):
    """Changes waiting for the person (answering comes with the closed pairing record, S4)."""

    def waiting(self) -> Page[models.Approval]:
        return self._list("/api/v1/approvals", models.Approval)

    def get(self, approval_id: str) -> models.Approval:
        return self._get(f"/api/v1/approvals/{_one(approval_id)}", models.Approval)

    def challenge(self, approval_id: str) -> models.ApprovalChallenge:
        """``blackbox approve``'s first step: a one-time challenge root proves from the person's own terminal."""
        return models.ApprovalChallenge.from_json(
            self._c.request("POST", f"/api/v1/approvals/{_one(approval_id)}/challenge", body={}).body)

    def confirm(self, approval_id: str) -> models.Approval:
        """Its second step: approved only when root wrote the challenge (refused: :class:`errors.ApprovalDenied`)."""
        return models.Approval.from_json(
            self._c.request("POST", f"/api/v1/approvals/{_one(approval_id)}/confirm", body={}).body)


__all__ = ["Approvals"]
