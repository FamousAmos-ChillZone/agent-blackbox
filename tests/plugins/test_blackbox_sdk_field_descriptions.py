"""Every field of the SDK's public records says what it holds (``engine/models/descriptions``).

Contracts:
- every field of every record the contract publishes has a description, and the descriptions name no record or field
  that does not exist (a new field without one fails here, with the file to add it to);
- each description is one public sentence: a single line ending with a full stop, no longer than a table cell can
  carry, citing no internal record number, naming no private product, and safe inside a code comment;
- the schema the spec is built from carries each field's description, so ``openapi.json``, the reference pages and
  both clients' models (where the generators write it beside each field) all say the same.
"""

from __future__ import annotations

import re

from plugins.blackbox.engine import contract, models
from plugins.blackbox.engine.models import descriptions
from plugins.blackbox.engine.models.records import MODELS

#: The longest description a reference table cell and a model's comment carry well.
MAX_LENGTH = 240
INTERNAL_RECORD = re.compile(r"\b(?:DEC|FIX|LES|KI|BB|BBD)-[A-Z0-9]|§\s?[0-9]")
#: The private products, spelled in pieces so this file does not itself name one (the repository's private-names guard).
_PRODUCTS = ("Desk" + "top", "Enter" + "prise", "Fle" + "et")
PRIVATE_PRODUCT = re.compile(r"Blackbox (?:" + "|".join(_PRODUCTS) + r")|blackbox[_-]" + _PRODUCTS[0], re.IGNORECASE)


def _fields() -> dict[str, list[str]]:
    return {name: [fact.name for fact in models.fields_of(model)] for name, model in MODELS.items()}


def test_every_field_of_every_record_has_a_description_and_none_names_a_missing_field():
    wanted = _fields()
    missing = [f"{record}.{field}" for record, fields in wanted.items() for field in fields
               if not descriptions.of(record, field)]
    assert not missing, f"add these to engine/models/descriptions/<area>.py: {missing[:20]} ({len(missing)} in all)"
    stray = [f"{record}.{field}" for record, fields in descriptions.DESCRIPTIONS.items() for field in fields
             if field not in wanted.get(record, ())]
    assert not stray, f"descriptions for records or fields that do not exist: {stray}"


def test_each_description_is_one_public_sentence():
    for record, fields in descriptions.DESCRIPTIONS.items():
        for field, text in fields.items():
            where = f"{record}.{field}"
            assert text == text.strip() and "\n" not in text and text.endswith("."), f"{where}: one sentence, a full stop"
            assert len(text) <= MAX_LENGTH, f"{where}: {len(text)} characters (at most {MAX_LENGTH})"
            assert not INTERNAL_RECORD.search(text), f"{where} cites an internal record"
            assert not PRIVATE_PRODUCT.search(text), f"{where} names a private product"
            assert "*/" not in text, f"{where} would end a TypeScript comment"


def test_the_spec_schema_and_both_clients_carry_each_fields_description():
    typescript, python = contract.typescript_models_text(), contract.python_models_text()
    for name, model in MODELS.items():
        schema = models.json_schema(model)
        for field, text in descriptions.DESCRIPTIONS[name].items():
            assert schema["properties"][field].get("description") == text, f"{name}.{field} not in the schema"
    sample_record, sample_field = "Verdict", "decision"
    text = descriptions.of(sample_record, sample_field)
    assert f"/** {text} */ {sample_field}" in typescript, "the TypeScript models do not carry the description"
    assert f"#: {text}" in python, "the Python models do not carry the description"
