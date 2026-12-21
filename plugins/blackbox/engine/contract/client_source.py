"""The Python client's models (``blackbox_sdk/models.py``), generated from the public records.

Usage::

    python_models_text()   # the exact text committed in the client

The client may not import the plugin, so it gets its own copy of every record — written by this
generator, never by hand, and compared byte for byte by the drift test. Each generated class is a
frozen dataclass with ``from_json(data)``: nested records become records, lists become tuples, a field
the engine left out takes its default, and every field the client does not know is kept in ``.extra``
(inside v1 the engine only adds fields, so an older client never breaks).
"""

from __future__ import annotations

from .. import models
from .routes import ROUTES

_HEADER = '''"""The engine SDK's records, as the client receives them.

GENERATED from the engine's public records (``plugins/blackbox/engine/models``) by
``python -m plugins.blackbox.engine.contract``. Do not edit: change the records and regenerate.

Usage::

    verdict = Verdict.from_json(answer.body)
    verdict.decision, verdict.findings[0].severity, verdict.extra
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import ClassVar, Mapping, Optional


class _Record:
    """``from_json`` for every record: nested records, tuples, defaults and ``extra``."""

    _NESTED: ClassVar[dict[str, type]] = {}

    @classmethod
    def from_json(cls, data: object):
        data = data if isinstance(data, dict) else {}
        known = {item.name for item in dataclasses.fields(cls)} - {"extra"}
        values: dict[str, object] = {}
        for name in known & set(data):
            value = data[name]
            nested = cls._NESTED.get(name)
            if isinstance(value, list):
                value = tuple(nested.from_json(item) if nested else item for item in value)
            elif nested is not None and isinstance(value, dict):
                value = nested.from_json(value)
            values[name] = value
        extra = {name: value for name, value in data.items() if name not in known}
        return cls(**values, extra=extra)
'''

_PY_TYPES = {"str": "str", "int": "int", "float": "float", "bool": "bool", "map": "Mapping[str, str]",
             "object": "Mapping[str, object]"}
_EMPTY = {"str": '""', "int": "0", "float": "0.0", "bool": "False"}


def _annotation(fact: models.FieldFact) -> str:
    one = fact.inner.__name__ if fact.kind == "record" else _PY_TYPES[fact.kind]
    if fact.many:
        one = f"tuple[{one}, ...]"
    return f"Optional[{one}]" if fact.optional else one


def _default(fact: models.FieldFact) -> str:
    """Every client field has a default, so a field the engine left out never breaks parsing."""
    if fact.optional:
        return "None"
    if fact.many:
        return "()"
    if fact.kind in ("map", "object"):
        return "field(default_factory=dict)"
    if fact.kind == "record":
        return f"field(default_factory={fact.inner.__name__})"
    if fact.default is not None and not fact.required:
        return repr(fact.default)
    return _EMPTY[fact.kind]


def _class_source(name: str, model: type) -> str:
    facts = models.fields_of(model)
    doc = " ".join((model.__doc__ or "").split())
    lines = ["", "", "@dataclass(frozen=True)", f"class {name}(_Record):", f'    """{doc}"""', ""]
    nested = {fact.name: fact.inner.__name__ for fact in facts if fact.kind == "record"}
    if nested:
        pairs = ", ".join(f'"{key}": {value}' for key, value in nested.items())
        lines += [f"    _NESTED: ClassVar[dict[str, type]] = {{{pairs}}}", ""]
    for fact in facts:
        lines.append(f"    {fact.name}: {_annotation(fact)} = {_default(fact)}")
    lines.append("    extra: Mapping[str, object] = field(default_factory=dict)")
    return "\n".join(lines)


def python_models_text() -> str:
    """The committed client models' exact text."""
    body = "".join(_class_source(name, model) for name, model in models.MODELS.items())
    names = ", ".join(f'"{name}"' for name in sorted(models.MODELS))
    return _HEADER + body + f"\n\n\n__all__ = [{names}]\n"


_ROUTES_HEADER = '''"""The v1 routes as the client knows them: each operation's method, path, scopes and whether it changes
state or may be held for the person.

GENERATED from the engine's route table (``plugins/blackbox/engine/contract/routes.py``) by
``python -m plugins.blackbox.engine.contract``. Do not edit: change the table and regenerate.
The test engine (``blackbox_sdk.testing``) enforces these scopes as the engine does.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Route:
    """One v1 operation."""

    method: str
    path: str
    operation: str
    scopes: tuple[str, ...]
    response: str
    many: bool = False
    changes: bool = False
    may_hold: bool = False


ROUTES: tuple[Route, ...] = (
'''


def python_routes_text() -> str:
    """The committed client route table's exact text."""
    rows = "".join(
        f"    Route({route.method!r}, {route.path!r}, {route.operation!r}, {route.scopes!r}, {route.response!r}, "
        f"many={route.many!r}, changes={route.changes!r}, may_hold={route.may_hold!r}),\n"
        for route in ROUTES)
    return _ROUTES_HEADER + rows + ')\n\n__all__ = ["ROUTES", "Route"]\n'


__all__ = ["python_models_text", "python_routes_text"]
