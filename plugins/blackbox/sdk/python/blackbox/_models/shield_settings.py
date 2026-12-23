"""The engine SDK's shield_settings screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/shield_settings_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class ShieldSettingOption(_Record):
    """One choice of a multi-pick field: its id, its name, its ``status`` (``supported`` or why it is not, such as ``needs-helper``), a ``logo`` path on this engine ("" none) and ``note``, the sentence that says why when it is not plainly supported."""

    id: str = ""  #: The choice's id, the value a multi-pick field stores.
    name: str = ''  #: The choice's name on the screen.
    status: str = ''  #: Whether the choice works here: supported, or a word saying why not, such as needs-helper.
    logo: str = ''  #: A path to the choice's logo on this engine; "" when it has none.
    note: str = ''  #: A sentence saying why the choice is not plainly supported; "" when it is.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSettingField(_Record):
    """One field of a shield's form. *kind*: ``toggle`` (the engage switch, ``ShieldSettingsForm.enabled``), ``multi-pick`` (ids from *options*) or ``lines`` (text typed one per line; each must match *pattern* in full when it has one — the shield still decides). *guards_key_places*: each picked option guards that choice's own key places (a wallet's)."""

    _NESTED: ClassVar[dict[str, type]] = {"options": ShieldSettingOption}

    key: str = ""  #: The field's key, which its saved values are named by.
    kind: Literal["toggle", "multi-pick", "lines"] | str = ""  #: The field's kind: toggle (the on/off switch), multi-pick (ids from options) or lines (text, one entry per line).
    label: str = ''  #: The field's label on the screen.
    help: str = ''  #: The field's help text on the screen.
    options: tuple[ShieldSettingOption, ...] = ()  #: The choices of a multi-pick field; empty for other kinds.
    pattern: str = ''  #: A regular expression each line of a lines field must match in full; "" when there is none.
    guards_key_places: bool = False  #: Whether each picked choice also guards that choice's own key places, such as a wallet's files.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSettingValues(_Record):
    """One option's values: a multi-pick field's chosen ids, or a lines field's lines (by the field's *key*)."""

    key: str = ""  #: The key of the field these values belong to.
    values: tuple[str, ...] = ()  #: The field's values: a multi-pick field's chosen ids, or a lines field's lines.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSettingUnread(_Record):
    """A stored entry the shield keeps out of force (it can not be read, or it is past the list's limit): its option, its text as stored (what a removal names), how Settings shows it, and why."""

    option: str = ""  #: The key of the field the stored entry belongs to.
    text: str = ''  #: The entry's text as stored, the text a removal names.
    shown: str = ''  #: How the entry is shown on the screen.
    why: str = ''  #: Why the entry is not in force: it can not be read, or it is past the list's limit.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSettingsForm(_Record):
    """One shield's settings as Settings draws them: its *fields* in order, whether it is *enabled*, the saved *values* of its other fields, the *problems* of the saved settings and the stored entries not in force."""

    _NESTED: ClassVar[dict[str, type]] = {"fields": ShieldSettingField, "values": ShieldSettingValues, "unreadable": ShieldSettingUnread}

    id: str = ""  #: The shield's id.
    enabled: bool = False  #: Whether the shield is switched on.
    fields: tuple[ShieldSettingField, ...] = ()  #: The form's fields in order, the on/off switch first.
    values: tuple[ShieldSettingValues, ...] = ()  #: The saved values of the form's fields other than the on/off switch.
    problems: tuple[str, ...] = ()  #: Sentences saying what is wrong with the saved settings; empty when nothing is.
    unreadable: tuple[ShieldSettingUnread, ...] = ()  #: Stored entries the shield keeps out of force.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSettingsChange(_Record):
    """Switch the shield on or off (*enabled*), replace the *values* of some of its fields, and/or remove stored entries not in force (*remove_unreadable*, by their option and text). Anything not named is kept. Switching it off, picking less, allowing more or listing fewer protected entries waits for the person."""

    _NESTED: ClassVar[dict[str, type]] = {"values": ShieldSettingValues, "remove_unreadable": ShieldSettingValues}

    enabled: Optional[bool] = None  #: Switch the shield on or off; null leaves it, and switching it off waits for the person.
    values: tuple[ShieldSettingValues, ...] = ()  #: Fields whose values to replace, each whole; fields not named are kept, and weakening ones wait for the person.
    remove_unreadable: tuple[ShieldSettingValues, ...] = ()  #: Stored entries not in force to remove, each by its field key and its stored text.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ShieldSettingField", "ShieldSettingOption", "ShieldSettingUnread", "ShieldSettingValues", "ShieldSettingsChange", "ShieldSettingsForm"]
