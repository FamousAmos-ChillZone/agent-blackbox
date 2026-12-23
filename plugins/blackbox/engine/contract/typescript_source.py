"""The TypeScript client's records and route scopes (``sdk/typescript/src/models.ts``), generated from the
public records and the route table, as the Python client's are (``client_source``).

Usage::

    typescript_models_text()   # the exact text committed in the TypeScript client

Each record is an ``interface``: a field the record must carry is required, one with a default is
optional (``?``), ``Optional[...]`` adds ``| null``, a tuple is a ``readonly`` array, and a field with
known values is those strings or any string (an open enum: a newer engine's value still type-checks). Fields a newer engine adds simply ride along on the object.
"""

from __future__ import annotations

from .. import models
from .routes import ROUTES

_HEADER = """// The engine SDK's records and route scopes, as the TypeScript client receives them.
//
// GENERATED from the engine's public records and route table (plugins/blackbox/engine) by
// `python -m plugins.blackbox.engine.contract`. Do not edit: change the source and regenerate.
"""
_TS = {"str": "string", "int": "number", "float": "number", "bool": "boolean", "map": "Record<string, string>",
       "object": "Record<string, unknown>"}


def _type(fact: models.FieldFact) -> str:
    if fact.kind == "record":
        one = fact.inner.__name__
    elif fact.choices:
        # An OPEN enum: the known values or any string (`string & {}` keeps the known ones in editors' completion).
        one = " | ".join([*(f'"{value}"' for value in fact.choices), "(string & {})"])
    else:
        one = _TS[fact.kind]
    if fact.many:
        one = f"readonly ({one})[]" if " | " in one else f"readonly {one}[]"
    return f"{one} | null" if fact.optional else one


def _interface(name: str, model: type) -> str:
    doc = " ".join((model.__doc__ or "").split())
    lines = ["", f"/** {doc} */", f"export interface {name} {{"]
    for fact in models.fields_of(model):
        lines.append(f"  {fact.name}{'' if fact.required else '?'}: {_type(fact)};")
    lines.append("}")
    return "\n".join(lines)


def _routes() -> str:
    rows = "\n".join(
        f'  {{ method: "{route.method}", path: "{route.path}", operation: "{route.operation}", '
        f'scopes: [{", ".join(repr(scope).replace(chr(39), chr(34)) for scope in route.scopes)}], '
        f'changes: {str(route.changes).lower()}, mayHold: {str(route.may_hold).lower()} }},'
        for route in ROUTES if not route.internal)   # the root helper's internal rows are not the client's
    return ("\n\n/** One v1 operation: its method, path and the scopes that may call it. */\n"
            "export interface Route {\n  method: string;\n  path: string;\n  operation: string;\n"
            "  scopes: readonly string[];\n  changes: boolean;\n  mayHold: boolean;\n}\n\n"
            f"export const ROUTES: readonly Route[] = [\n{rows}\n];\n")


def typescript_models_text() -> str:
    """The committed TypeScript models' exact text."""
    body = "\n".join(_interface(name, model) for name, model in models.MODELS.items())
    return _HEADER + body + _routes()


__all__ = ["typescript_models_text"]
