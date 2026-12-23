"""The person's own agent history through v1, the owner's (the companion app's Settings screen): whether the text of
their prompts is kept, and deleting what was kept.

Usage::

    history.prompt_text()                     # -> models.PromptTextState
    history.delete_prompt_text()              # -> models.PromptTextDeleted (it can not be undone)

Both are the dashboard's own (``agent_hooks.tracking.prompt_text``: ``status`` and ``delete_stored``, what
``GET /api/agent-instances/prompt-text`` and ``POST /api/agent-instances/prompt-text/delete`` serve), never a second
copy. Deleting removes the text from every timeline entry that holds one (``store.strip_text``) and nothing else: the
entries, the findings and the audit trail stay.

WHY the delete is not held for the person: it turns no protection down and lowers no privacy — it is the person's
right to erase their own kept text, and the dashboard's route applies it at once with no confirmation
(``test_blackbox_dashboard_state_routes``: ``OWN_DATA``). Only the owner may call it (the route table's scope).

"""

from __future__ import annotations

from typing import Any

from .. import models


def _state(status: Any) -> models.PromptTextState:
    """``agent_hooks.prompt_text.Status`` as the public record (its ``since`` 0 — never changed — is None)."""
    return models.PromptTextState(stored=int(status.stored), since=float(status.since) or None,
                                  statement=str(status.statement))


def prompt_text() -> models.PromptTextState:
    """Whether prompt text is kept now: the dashboard's ``prompt_text.status``."""
    from ... import agent_hooks
    return _state(agent_hooks.tracking.prompt_text.status())


def delete_prompt_text() -> models.PromptTextDeleted:
    """Delete every kept prompt text now (``prompt_text.delete_stored``); the state after it."""
    from ... import agent_hooks
    deleted = agent_hooks.tracking.prompt_text.delete_stored()
    return models.PromptTextDeleted(deleted=int(deleted), prompt_text=prompt_text())


__all__ = ["delete_prompt_text", "prompt_text"]
