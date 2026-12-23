"""The v1 operations of the File Shield page and its permissions card (engine SDK A2, design §19; DEC-302): parse the
body as its public record, call the engine's File Shield entries, and answer the record, a page, a held change (428) or
the error.

Usage::

    FILE_HANDLERS["shields.files.protected"](call)   # -> a JSON response

Every one is the owner's (the route table's scopes; the router refuses an agent before a handler runs). A refusal is
File Shield's own, its words kept (``change_handlers``' guard): a path it will not protect, an editor it can not open.
"""

from __future__ import annotations

from typing import Any, Callable

from ... import engine
from . import answers
from .change_handlers import guarded, outcome, record
from .handlers import Call

#: The refusals one read may ask for (File Shield's own cap).
MAX_REFUSALS = 200


def _refusals(call: Call) -> Any:
    raw = call.query.get("limit") or "50"
    if not raw.isdigit():
        return answers.error(call.request, 400, "invalid_request", "limit is a number", param="limit")
    found = call.front.file_refusals(limit=min(int(raw), MAX_REFUSALS))
    return answers.page(found, None)


def _changes(call: Call) -> Any:
    try:
        found = call.front.file_changes(cursor=call.query.get("cursor") or "")
    except ValueError as bad:
        return answers.error(call.request, 400, "invalid_request", str(bad))
    return answers.page(found.items, found.next_cursor)


def _protect(call: Call) -> Any:
    return outcome(call, call.front.protect_item(record(call, engine.models.ProtectRequest).path), many=True)


def _unprotect(call: Call) -> Any:
    return outcome(call, call.front.unprotect_item(record(call, engine.models.ProtectRequest).path), many=True)


def _open(call: Call) -> Any:
    return outcome(call, call.front.open_in_sandbox(record(call, engine.models.OpenInSandbox).app))


def _catalogue(call: Call) -> Any:
    return answers.ok(call.front.permission_catalogue(agent=call.query.get("agent") or "",
                                                      project=call.query.get("project") or ""))


def _shield_events(call: Call) -> Any:
    # The Playground's tests go to the owner only (the route is the owner's; said here too, so no other scope gets them).
    found = call.front.shield_events(call.ident, playground=call.caller.scope == engine.contract.OWNER)
    return answers.page(found, None) if found is not None else answers.error(call.request, 404, "not_found",
                                                                              "no such shield")


FILE_HANDLERS: dict[str, Callable[[Call], Any]] = {name: guarded(work) for name, work in {
    "shields.events": _shield_events,
    "permissions.catalogue": _catalogue,
    "permissions.held_back": lambda call: answers.page(call.front.asks.held_back(), None),
    "permissions.clear": lambda call: outcome(call, call.front.permission_clear(record(call, engine.models.PermissionClear))),
    "permissions.folders_set": lambda call: outcome(call, call.front.folder_set(record(call, engine.models.FolderSet))),
    "permissions.folders_clear": lambda call: outcome(call, call.front.folder_clear(record(call, engine.models.FolderClear))),
    "permissions.open_place_accept": lambda call: outcome(call, call.front.open_place_accept(record(call, engine.models.OpenPlaceChange))),
    "permissions.open_place_clear": lambda call: outcome(call, call.front.open_place_clear(record(call, engine.models.OpenPlaceChange))),
    "permissions.stop_for_restart": lambda call: outcome(call, call.front.stop_for_restart(record(call, engine.models.AgentStop))),
    "shields.files.protected": lambda call: answers.page(call.front.protected_items(), None),
    "shields.files.protect": _protect,
    "shields.files.unprotect": _unprotect,
    "shields.files.refusals": _refusals,
    "shields.files.changes": _changes,
    "shields.files.sandbox": lambda call: answers.ok(call.front.sandbox()),
    "shields.files.open": _open,
}.items()}

__all__ = ["FILE_HANDLERS"]
