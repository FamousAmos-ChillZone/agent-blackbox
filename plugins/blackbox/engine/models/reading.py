"""``read_record(model, data)``: a request body as a public record, strictly — the fields the record declares, each
of its type and, where the record names them, one of its values; nothing else gets in.

Usage::

    change = read_record(models.PermissionChange, json.loads(body))   # raises BadRecord with words for the caller

A field left out takes the record's default; a required one left out, an unknown field, a wrong type or a value the
record does not allow is refused (the handler answers 400 ``invalid_request`` with the words). A nested record is
read the same way. ``bool`` is never read as a number, a number never as text.
"""

from __future__ import annotations

from typing import Any, Mapping

from .schema import FieldFact, fields_of

_TYPES = {"str": str, "int": int, "float": (int, float), "bool": bool}


class BadRecord(ValueError):
    """The body is not this record (the message says why, for the caller)."""


def _value(fact: FieldFact, value: Any) -> Any:
    if value is None:
        if fact.optional:
            return None
        raise BadRecord(f"{fact.name} can not be empty")
    if fact.many:
        if not isinstance(value, list):
            raise BadRecord(f"{fact.name} is a list")
        return tuple(_one(fact, each) for each in value)
    return _one(fact, value)


def _one(fact: FieldFact, value: Any) -> Any:
    if fact.kind == "record":
        return read_record(fact.inner, value)
    wanted = _TYPES.get(fact.kind)
    if wanted is None or isinstance(value, bool) and fact.kind != "bool" or not isinstance(value, wanted):
        raise BadRecord(f"{fact.name} is a {fact.kind}")
    if fact.choices and value not in fact.choices:
        raise BadRecord(f"{fact.name} is one of: {', '.join(fact.choices)}")
    return float(value) if fact.kind == "float" else value


def read_record(model: type, data: Any) -> Any:
    if not isinstance(data, Mapping):
        raise BadRecord(f"a {model.__name__} is a JSON object")
    facts = {fact.name: fact for fact in fields_of(model)}
    unknown = sorted(set(data) - set(facts))
    if unknown:
        raise BadRecord(f"{model.__name__} has no field {unknown[0]}")
    missing = [name for name, fact in facts.items() if fact.required and name not in data]
    if missing:
        raise BadRecord(f"{model.__name__} needs {missing[0]}")
    return model(**{name: _value(facts[name], value) for name, value in data.items()})


__all__ = ["BadRecord", "read_record"]
