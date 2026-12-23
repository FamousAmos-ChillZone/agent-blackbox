"""Read a public record's fields as plain facts: their type, whether they may be left out, their choices.

Usage::

    for item in fields_of(Verdict): item.name, item.kind, item.inner, item.required, item.choices
    json_schema(Verdict)            # the JSON Schema object the spec lists under components.schemas

``kind`` is one of ``str int float bool object record map`` with ``inner`` the record class for a
record; ``many`` marks a tuple. Any other type raises :class:`TypeError`, so a record can not carry a
type the spec and the generated clients do not understand.
"""

from __future__ import annotations

import collections.abc
import dataclasses
import typing
from dataclasses import dataclass
from typing import Optional

from ..choices import CHOICES
from ..records import MODELS

_PLAIN = {str: "str", int: "int", float: "float", bool: "bool"}
_JSON_TYPES = {"str": "string", "int": "integer", "float": "number", "bool": "boolean"}


@dataclass(frozen=True)
class FieldFact:
    """One field of a record, as the generators need it."""

    name: str
    kind: str
    inner: Optional[type]
    many: bool
    optional: bool
    required: bool
    choices: tuple[str, ...]
    default: object


def _classify(hint: object) -> tuple[str, Optional[type], bool, bool]:
    """(kind, record class, many, optional) for a type hint."""
    origin, args = typing.get_origin(hint), typing.get_args(hint)
    if origin is typing.Union and len(args) == 2 and type(None) in args:
        kind, inner, many, _ = _classify(next(arg for arg in args if arg is not type(None)))
        return kind, inner, many, True
    if origin is tuple and len(args) == 2 and args[1] is Ellipsis:
        kind, inner, many, optional = _classify(args[0])
        if many or optional:
            raise TypeError(f"unsupported nested type {hint!r}")
        return kind, inner, True, False
    if origin in (collections.abc.Mapping, dict):
        return ("map" if args == (str, str) else "object"), None, False, False
    if hint in _PLAIN:
        return _PLAIN[hint], None, False, False
    if isinstance(hint, type) and hint.__name__ in MODELS and MODELS[hint.__name__] is hint:
        return "record", hint, False, False
    raise TypeError(f"unsupported field type {hint!r}")


def fields_of(model: type) -> list[FieldFact]:
    """The fields of the public record *model*, in order."""
    hints = typing.get_type_hints(model)
    facts = []
    for item in dataclasses.fields(model):
        kind, inner, many, optional = _classify(hints[item.name])
        has_default = item.default is not dataclasses.MISSING or item.default_factory is not dataclasses.MISSING
        default = item.default if item.default is not dataclasses.MISSING else None
        facts.append(FieldFact(item.name, kind, inner, many, optional, not has_default,
                               tuple(item.metadata.get(CHOICES, ())), default))
    return facts


def choices(model: type, name: str) -> tuple[str, ...]:
    """The allowed values of field *name* of *model* (empty: any value of its type)."""
    return next(fact.choices for fact in fields_of(model) if fact.name == name)


def _value_schema(fact: FieldFact) -> dict:
    if fact.kind == "record":
        one: dict = {"$ref": f"#/components/schemas/{fact.inner.__name__}"}
    elif fact.kind == "map":
        one = {"type": "object", "additionalProperties": {"type": "string"}}
    elif fact.kind == "object":
        one = {"type": "object"}
    else:
        one = {"type": _JSON_TYPES[fact.kind]}
    if fact.choices:
        one["enum"] = list(fact.choices)
    if fact.many:
        one = {"type": "array", "items": one}
    if fact.optional:
        one = {"anyOf": [one, {"type": "null"}]}
    return one


def json_schema(model: type) -> dict:
    """The JSON Schema of *model*: every field, which are required, and the record's description.
    ``additionalProperties`` stays open: inside v1 a record only gains fields."""
    facts = fields_of(model)
    schema = {"type": "object", "description": " ".join((model.__doc__ or "").split()),
              "properties": {fact.name: _value_schema(fact) for fact in facts}}
    required = [fact.name for fact in facts if fact.required]
    if required:
        schema["required"] = required
    return schema


__all__ = ["FieldFact", "choices", "fields_of", "json_schema"]
