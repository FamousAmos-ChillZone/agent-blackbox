"""A stand-in for the engine SDK's ``approvals`` namespace (``bb.approvals``), for ``blackbox approve``'s tests: the
held changes it lists, the challenge it answers (or the refusal it raises) and what confirm says. Records and errors are
the bundled SDK's own (``kernel.bundled_sdk``)."""

from __future__ import annotations

from _blackbox_loader import load_blackbox

sdk = load_blackbox("kernel.bundled_sdk").client()


class FakeApprovals:
    def __init__(self, waiting, *, nonce="n0nce", refuse_challenge="", confirmed=True):
        self.held = [sdk.models.Approval(id=ident, reasons=tuple(reasons)) for ident, reasons in waiting]
        self.nonce, self.refuse_challenge, self.confirmed, self.asked = nonce, refuse_challenge, confirmed, []

    def waiting(self):
        return sdk.Page(tuple(self.held), None)

    def challenge(self, ident):
        self.asked.append(("challenge", ident))
        if self.refuse_challenge:
            raise sdk.errors.BlackboxError(self.refuse_challenge, code="approval_expired")
        return sdk.models.ApprovalChallenge(nonce=self.nonce, folder="/somewhere/else")

    def confirm(self, ident):
        self.asked.append(("confirm", ident))
        if not self.confirmed:
            raise sdk.errors.ApprovalDenied("not confirmed: protection stays on", code="approval_denied")
        return sdk.models.Approval(id=ident, state="approved")
