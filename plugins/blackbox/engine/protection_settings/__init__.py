"""The protection settings the companion app's Settings screen reads and changes through v1 beyond the mode, the block
severity and the notifications (``engine.configuration`` holds those): each detection category's policy and its
screen name.

Every value is read from the dashboard's own settings view (``kernel.settings.read_settings``, what
``GET /api/settings`` serves), and every change is a part of the same ``/api/settings`` payload the dashboard's Save
sends, so the kernel's validators check it and ``approvals.weakening`` judges it — never a second copy of either.
Turning a category off or raising the severity it flags from waits for the person (the judge's ``_categories``).

Usage::

    fields = protection_settings.read(view)                # Settings' fields, from a read_settings() view
    payload.update(protection_settings.payload(change))    # the /api/settings parts of a SettingsChange

A change naming a category there is none of, one category twice, or a category with nothing to change raises
``models.BadRecord`` naming the field (the handler's 400 ``invalid_request`` with its ``param``).
"""

from __future__ import annotations

from typing import Any, Mapping

from .. import models
from ...kernel.config import DETECTION_CATEGORIES


def read(view: Mapping[str, Any]) -> dict[str, Any]:
    """The fields of ``models.Settings`` this module owns, from the settings view *view*."""
    saved = view.get("categories") if isinstance(view.get("categories"), Mapping) else {}
    labels = view.get("category_labels") if isinstance(view.get("category_labels"), Mapping) else {}
    return {"categories": tuple(_category(key, saved.get(key)) for key in DETECTION_CATEGORIES),
            "category_labels": {str(key): str(label) for key, label in labels.items()}}


def _category(key: str, policy: Any) -> models.CategorySetting:
    policy = policy if isinstance(policy, Mapping) else {}
    floor = str(policy.get("min_severity") or "info")
    return models.CategorySetting(key=key, enabled=policy.get("enabled") is not False,
                                  min_severity=floor if floor in models.choices(models.CategorySetting, "min_severity")
                                  else "info")


def payload(change: models.SettingsChange) -> dict[str, Any]:
    """The ``/api/settings`` payload parts of *change* this module owns (empty: it names none of them)."""
    return {"categories": _categories(change.categories)} if change.categories else {}


def _categories(changes: tuple[models.CategoryChange, ...]) -> dict[str, dict[str, Any]]:
    """``{category: {"enabled"?, "min_severity"?}}``, as the dashboard's Save sends it (the kernel validates the values)."""
    out: dict[str, dict[str, Any]] = {}
    for index, each in enumerate(changes):
        where = f"categories[{index}]"
        if each.key not in DETECTION_CATEGORIES:
            raise models.BadRecord(f"there is no detection category {each.key!r}", param=f"{where}.key")
        if each.key in out:
            raise models.BadRecord(f"the category {each.key} is named twice", param=f"{where}.key")
        section = {name: value for name, value in (("enabled", each.enabled), ("min_severity", each.min_severity))
                   if value is not None}
        if not section:
            raise models.BadRecord(f"the change of {each.key} names neither enabled nor min_severity", param=where)
        out[each.key] = section
    return out


__all__ = ["payload", "read"]
