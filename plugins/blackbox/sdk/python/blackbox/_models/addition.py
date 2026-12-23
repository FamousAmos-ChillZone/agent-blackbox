"""The engine SDK's addition screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/addition_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from .._record import _Record


@dataclass(frozen=True)
class ShieldAddition(_Record):
    """What an installed add-on serves on a shield: ``shield`` and ``name`` say which, ``provider`` is the add-on's package, ``data`` its record as JSON (the listing's ``schema`` describes it)."""

    shield: str = ""  #: The shield the addition is served on.
    name: str = ""  #: The addition's name on that shield.
    provider: str = ""  #: The package name of the add-on that serves it.
    data: Mapping[str, object] = field(default_factory=dict)  #: The add-on's own record as JSON; the listing's schema describes it.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldAdditionInfo(_Record):
    """One addition a shield serves: ``method`` GET (it only reads) or POST (it changes); ``params``, the query names a GET reads; ``schema``, the JSON Schema of its ``data``; ``judged``, a POST that may wait for the person (428)."""

    name: str = ""  #: The addition's name on the shield.
    method: str = ""  #: GET when it only reads, POST when it changes something.
    provider: str = ""  #: The package name of the add-on that serves it.
    params: tuple[str, ...] = ()  #: The query parameter names a GET addition reads; empty when it reads none.
    schema: Mapping[str, object] = field(default_factory=dict)  #: The JSON Schema of the data the addition answers.
    judged: bool = False  #: True for a POST that may wait for the person's confirmation (answered with HTTP 428).
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AdditionChange(_Record):
    """A change sent to addition ``name`` of a shield: ``body`` is the add-on's own (its JSON object, as it takes it)."""

    name: str = ""  #: The addition on the shield the change is sent to.
    body: Mapping[str, object] = field(default_factory=dict)  #: The add-on's own JSON object for the change, as the add-on takes it.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AdditionChange", "ShieldAddition", "ShieldAdditionInfo"]
