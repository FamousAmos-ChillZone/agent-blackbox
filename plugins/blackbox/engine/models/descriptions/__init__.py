"""What each field of every public record holds, in plain words: the one place the contract's field descriptions live.

Usage::

    from plugins.blackbox.engine.models import descriptions
    descriptions.of("Verdict", "decision")   # "What Blackbox decided: ..." ("" for a field with none)
    descriptions.DESCRIPTIONS["Finding"]     # every field of one record, in its own order

The schema generator (``models.fields.schema.json_schema``) reads them into ``openapi.json``; from there they reach
the reference pages, and the client generators write them beside each field of both clients' models. One file per area
of the records (``core``, ``agents``, ``network``, ``settings``, ``shields``, ``threats``), each a plain table
``FIELDS = {record: {field: description}}``.

WHY a table beside the records and not text on each field: the record files change often, under several hands, and a
description on every field line would turn each of those changes into a conflict. A test
(``tests/plugins/test_blackbox_sdk_field_descriptions.py``) keeps the two in step: every field of every record has a
description here, and nothing here names a field that does not exist.

Each description says what the field holds, checked against the code that fills it; public wording only (no internal
record numbers, no product or people's names), one sentence ending with a full stop.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping

from . import agents, core, network, settings, shields, threats

_AREAS = (core, agents, network, settings, shields, threats)


def _merged() -> dict[str, dict[str, str]]:
    merged: dict[str, dict[str, str]] = {}
    for area in _AREAS:
        for record, fields in area.FIELDS.items():
            if record in merged:
                raise ValueError(f"the record {record} is described in two areas")
            merged[record] = dict(fields)
    return merged


#: Every record's field descriptions: ``{record name: {field name: description}}``.
DESCRIPTIONS: Mapping[str, Mapping[str, str]] = MappingProxyType(_merged())


def of(record: str, field: str) -> str:
    """The description of *field* of the record named *record*; "" when it has none (an add-on's own record)."""
    return DESCRIPTIONS.get(record, {}).get(field, "")


__all__ = ["DESCRIPTIONS", "of"]
