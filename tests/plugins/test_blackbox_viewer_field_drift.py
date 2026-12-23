"""Every field of every record the read-only view reads is classified, so a field added later can not reach it unreduced
(BB-137, DEC-332).

The read-only view (the web demo's guest view) reads the engine's records only through ``engine.viewer``: one
reduction per record kind, each a ``dataclasses.replace`` that names the fields it empties. A ``replace`` keeps every
field it does not name — so a field added to a record later (a new folder, a new free-text note) would reach the guest
whole, and no other test would notice. The review asked for a guard that fails closed on that drift. This file is it:

- :data:`TABLES` classifies EVERY field of each record a reduction returns, and of every nested record it reduces in
  place, as what the reduction does to it today (read from ``engine/viewer/__init__.py``);
- the field sets must equal the tables exactly: a NEW FIELD FAILS HERE until someone decides, in this table and in the
  reduction, what the view may see of it — that failure is the point, never a nuisance to silence by adding KEPT;
- each record is built with every field filled (markers, a "/" in them so a place-free field must be emptied, and a
  second pass with plain words that must stay), reduced, and checked field by field against its classification;
- every public reduction in ``engine.viewer`` has a table, so a new reduction can not be added unclassified.
"""

from __future__ import annotations

import dataclasses
import inspect
import types
import typing
from collections.abc import Mapping
from typing import Any, Callable

import pytest
from _blackbox_loader import load_blackbox

viewer = load_blackbox("engine.viewer")
models = viewer.models
_RECORDS = load_blackbox("engine.models.records")
CHOICES, TIERS = _RECORDS.CHOICES, _RECORDS.TIERS
MARK = "MARKER-viewer-drift"


@dataclasses.dataclass(frozen=True)
class Treatment:
    """What a reduction does to one field: *expect(record, value)* is the value the view must read, given the whole
    original *record* (some treatments depend on a sibling field) and the field's original *value*."""

    word: str
    expect: Callable[[Any, Any], Any]


def _empty(value: Any) -> Any:
    """The empty value of *value*'s kind: what an emptied field must read ("" also for a one_of word: the view's)."""
    if dataclasses.is_dataclass(value):
        return None   # a nested record emptied whole (``latest_action``)
    for kind, empty in ((bool, False), (str, ""), (tuple, ()), (Mapping, {}), (int, 0), (float, 0.0)):
        if isinstance(value, kind):
            return empty
    raise TypeError(f"no empty value known for {type(value).__name__}")


def _place_free(text: str) -> str:
    """The test's own reading of a place-free text: emptied whole when it holds a place (every place marker here holds
    a "/"), kept whole otherwise — never trimmed."""
    return "" if "/" in text else text


KEPT = Treatment("kept", lambda record, value: value)
EMPTIED = Treatment("emptied", lambda record, value: _empty(value))
PLACE_FREE = Treatment("place-free", lambda record, value: _place_free(value))
#: A tuple of texts, each place-free on its own (its length stays: ShieldStatus.problems).
PLACE_FREE_EACH = Treatment("place-free each", lambda record, value: tuple(map(_place_free, value)))
#: A tuple of ids, each read as :func:`viewer.opaque` (a step's threats carry no tier, any may be the person's rule; an
#: instance's sub-agents are hashes of their session ids).
OPAQUE_EACH = Treatment("opaque each", lambda record, value: tuple(map(viewer.opaque, value)))
#: A finding's id: a public graph's stays (it names the threat), any other tier's is opaque (it may hold the host a
#: watch rule watches).
PUBLIC_ID = Treatment("public id or opaque",
                      lambda record, value: value if record.tier in viewer.PUBLIC_TIERS else viewer.opaque(value))
#: Our own words by the finding's category, never the rule's title (it can carry the indicator it matched).
CATEGORY_TITLE = Treatment("category title",
                           lambda record, value: viewer.CATEGORY_TITLES.get(record.category, viewer.FINDING_TITLE))
#: Our own words by the event's outcome, never the event's title (it names the path or the host).
OUTCOME_TITLE = Treatment("outcome title",
                          lambda record, value: viewer.EVENT_TITLES.get(record.outcome, viewer.EVENT_TITLE))
#: An id that is a hash of the session id or of the folder and the day (an instance's), read as :func:`viewer.opaque`
#: so a guest can not hash guessed folders; an empty one ("no parent") stays empty.
OPAQUE = Treatment("opaque", lambda record, value: viewer.opaque(value) if value else "")
#: Health's proof: None, the record's own "no proof" (a nonce asked for none).
NO_PROOF = Treatment("none", lambda record, value: None)
#: A fact's value: emptied when the fact is shown fixed-width (``mono``: a path, a host, an address, a key) or its label
#: names the person (:data:`viewer.PERSONAL_FACT_LABELS`: the account, the program, the session...), otherwise
#: place-free (the agent, the change, Blackbox's own words).
EMPTIED_WHEN_NAMED = Treatment("emptied when mono or a personal label, else place-free",
                               lambda record, value: "" if record.mono or record.label in viewer.PERSONAL_FACT_LABELS
                               else _place_free(value))


@dataclasses.dataclass(frozen=True)
class ReducedBy:
    """A nested record (or a tuple of them) reduced in place by the table of *record* (a class name in TABLES)."""

    record: str
    word: str = "reduced by"


# -- the tables: record class -> {field: treatment}, as engine/viewer reduces them today ------------------------------

TABLES: dict[str, dict[str, Treatment | ReducedBy]] = {
    # viewer.finding = verdicts.agent_view (rule and source emptied; evidence, matched and fields too for a finding in
    # the person's prompt) + the view's own replace (which empties evidence, matched and fields for every finding).
    "Finding": {
        "id": PUBLIC_ID, "category": KEPT, "severity": KEPT, "title": CATEGORY_TITLE, "tier": KEPT, "confirmed": KEPT,
        "tool": KEPT, "kind": KEPT, "rule": EMPTIED, "advice": EMPTIED, "at": KEPT, "agent": KEPT, "project": EMPTIED,
        "matched": EMPTIED, "evidence": EMPTIED, "fields": EMPTIED, "key": EMPTIED, "blocking": KEPT, "rank": KEPT,
        "event": KEPT, "decision": KEPT, "found_in": KEPT, "session": EMPTIED, "folder": EMPTIED, "after_install": KEPT,
        "occurrence": EMPTIED, "source": EMPTIED, "host_agent": EMPTIED,
    },
    # latest_action (an AgentAction, whose ``what`` quotes the command or path) is emptied whole: None.
    "AgentInstance": {
        "id": OPAQUE, "agent": KEPT, "kind": KEPT, "status": KEPT, "started": KEPT, "last": KEPT, "ended": KEPT,
        "end_reason": KEPT, "parent": OPAQUE, "sub_agents": OPAQUE_EACH, "project": EMPTIED, "task": EMPTIED, "model": KEPT,
        "launch": EMPTIED, "protection": KEPT, "protection_label": KEPT, "waiting_for": KEPT, "checked": KEPT,
        "refused": KEPT, "flagged": KEPT, "too_late": KEPT, "last_action": EMPTIED, "root_note": EMPTIED, "type": KEPT,
        "prompts": KEPT, "latest_action": EMPTIED, "cwd": EMPTIED, "profile": EMPTIED, "agent_name": KEPT,
    },
    "Agent": {
        "id": KEPT, "name": KEPT, "installed": KEPT, "protected": KEPT, "custom": KEPT, "kind": KEPT, "folder": EMPTIED,
        "reason": PLACE_FREE,
    },
    "AgentUnprotectedRun": {
        "pid": KEPT, "agent": KEPT, "name": KEPT, "launch": EMPTIED, "profile": EMPTIED, "started": KEPT,
        "folder": EMPTIED, "reason": PLACE_FREE,
    },
    "AgentCoverage": {
        "agent": KEPT, "name": KEPT, "state": KEPT, "detail": PLACE_FREE, "last_event": KEPT, "events": KEPT,
        "unprotected_runs": KEPT,
    },
    "ConnectedAgent": {
        "kind": KEPT, "folder": EMPTIED, "label": PLACE_FREE, "active": KEPT, "findings": KEPT, "local": KEPT,
        "blackbox_host": KEPT, "dashboard_managed": KEPT,
    },
    "AgentAttachCoverage": {
        "auto_attach": KEPT, "unprotected": ReducedBy("AttachedAgent"), "recent": ReducedBy("AttachedAgent"),
    },
    "AttachedAgent": {"kind": KEPT, "target": EMPTIED, "label": PLACE_FREE, "seq": KEPT, "at": KEPT},
    # options (File Shield's protected places, Trader Shield's wallets) are emptied whole: ShieldOption is never read.
    "ShieldStatus": {
        "id": KEPT, "name": KEPT, "enabled": KEPT, "blocking": KEPT, "tagline": KEPT, "beta": KEPT, "claims": KEPT,
        "options": EMPTIED, "problems": PLACE_FREE_EACH, "sections": ReducedBy("ShieldSection"),
    },
    "ShieldSection": {"title": KEPT, "help": KEPT, "rows": ReducedBy("ShieldRow")},
    "ShieldRow": {"icon": KEPT, "state": KEPT, "text": PLACE_FREE, "sub": PLACE_FREE, "logo": KEPT},
    "ShieldEvent": {
        "at": KEPT, "identifier": OPAQUE, "title": OUTCOME_TITLE, "severity": KEPT, "outcome": KEPT, "tool": KEPT,
        "command": EMPTIED, "asked": EMPTIED, "logo": KEPT, "story": EMPTIED,
        "session": ReducedBy("ShieldEventSession"), "what_to_do": EMPTIED, "facts": ReducedBy("ShieldEventFact"),
        "timeline": ReducedBy("ShieldEventStep"), "event_id": OPAQUE,
    },
    "ShieldEventSession": {
        "id": EMPTIED, "agent": KEPT, "model": KEPT, "start": KEPT, "end": KEPT, "status": KEPT, "steps": KEPT,
    },
    "ShieldEventFact": {"label": KEPT, "value": EMPTIED_WHEN_NAMED, "mono": KEPT},
    "ShieldEventStep": {
        "type": KEPT, "at": KEPT, "tool": KEPT, "label": EMPTIED, "result": EMPTIED, "threats": OPAQUE_EACH,
        "threat_titles": EMPTIED, "this": KEPT,
    },
    "FreezeStatus": {
        "frozen": KEPT, "since": KEPT, "reason": EMPTIED, "level": KEPT, "organisation": EMPTIED, "in_effect": KEPT,
    },
    "PublicList": {
        "id": KEPT, "name": KEPT, "names": KEPT, "problem": PLACE_FREE, "refused": KEPT, "copy_date": KEPT,
    },
    "Health": {
        "state": KEPT, "api": KEPT, "engine_version": KEPT, "home": EMPTIED, "instance_id": EMPTIED, "proof": NO_PROOF,
    },
}

#: Each public reduction of engine.viewer -> the record class it takes and returns.
REDUCTIONS = {
    "finding": "Finding", "instance": "AgentInstance", "agent": "Agent", "unprotected": "AgentUnprotectedRun",
    "coverage": "AgentCoverage", "connected": "ConnectedAgent", "attach_coverage": "AgentAttachCoverage",
    "shield": "ShieldStatus", "shield_event": "ShieldEvent", "freeze": "FreezeStatus", "public_list": "PublicList",
    "health": "Health",
}


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    """viewer.opaque reads (and makes) its secret in Blackbox's home: a temp one per test."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))


def _record_class(name: str) -> type:
    return getattr(models, name)


def _dataclasses_in(annotation: Any) -> list[type]:
    """Every record class an annotation names (inside Optional, tuple, Mapping)."""
    if dataclasses.is_dataclass(annotation):
        return [annotation]
    return [found for argument in typing.get_args(annotation) for found in _dataclasses_in(argument)]


def _classified_classes() -> list[str]:
    """The tables' record classes reached from the reductions, through every ReducedBy."""
    reached, waiting = [], list(REDUCTIONS.values())
    while waiting:
        name = waiting.pop()
        if name not in reached:
            reached.append(name)
            waiting.extend(each.record for each in TABLES[name].values() if isinstance(each, ReducedBy))
    return sorted(reached)


# -- 1. the field sets equal the tables -------------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(TABLES))
def test_every_field_of_a_reduced_record_is_classified(name):
    """A field added to the record fails here until someone classifies it here AND decides it in the reduction."""
    fields = {field.name for field in dataclasses.fields(_record_class(name))}
    table = set(TABLES[name])
    assert fields - table == set(), f"{name}: new fields nobody classified for the read-only view"
    assert table - fields == set(), f"{name}: the table names fields the record no longer has"


def test_every_table_is_reached_from_a_reduction_and_kept_fields_hold_no_record():
    """No orphan table; and a KEPT field never holds a nested record (its own new fields would reach the view unseen:
    a nested record is emptied whole or reduced by a table of its own)."""
    assert sorted(TABLES) == _classified_classes()
    for name, table in TABLES.items():
        hints = typing.get_type_hints(_record_class(name))
        for field, treatment in table.items():
            nested = _dataclasses_in(hints[field])
            if isinstance(treatment, ReducedBy):
                assert [each.__name__ for each in nested] == [treatment.record], f"{name}.{field}"
            elif treatment is not EMPTIED:
                assert nested == [], f"{name}.{field} holds a record: reduce it by a table, or empty it whole"


# -- 2. behaviour: a filled record reduces as classified --------------------------------------------------------------

def _fill(annotation: Any, field: str, *, place: bool, flag: bool) -> Any:
    """A value of *annotation* with every part filled: texts are markers (with a "/" when *place*), bools *flag*."""
    if dataclasses.is_dataclass(annotation):
        return _build(annotation, place=place, flag=flag)
    origin, arguments = typing.get_origin(annotation), typing.get_args(annotation)
    if origin in (typing.Union, types.UnionType):
        return _fill(next(each for each in arguments if each is not type(None)), field, place=place, flag=flag)
    if origin is tuple:
        return (_fill(arguments[0], field, place=place, flag=flag),)
    if origin in (Mapping, dict):
        return {"k": f"{MARK}{'/' if place else '-'}{field}"}
    simple = {str: f"{MARK}{'/' if place else '-'}{field}", bool: flag, int: 7, float: 7.5}
    if annotation in simple:
        return simple[annotation]
    raise TypeError(f"{field}: no filler for {annotation!r} — teach _fill the new type")


def _build(cls: type, *, place: bool, flag: bool) -> Any:
    """*cls* with EVERY field filled; a one_of field takes a valid word (the first choice, or the last when not
    *flag*: a finding's tier then reads both verified and local)."""
    hints, values = typing.get_type_hints(cls), {}
    for field in dataclasses.fields(cls):
        choices = field.metadata.get(CHOICES)
        if choices:
            values[field.name] = choices[0] if flag else choices[-1]
        else:
            values[field.name] = _fill(hints[field.name], field.name, place=place, flag=flag)
    return cls(**values)


def _expected(record: Any) -> Any:
    """*record* as its table says the view must read it."""
    table, changes = TABLES[type(record).__name__], {}
    for field, treatment in table.items():
        value = getattr(record, field)
        if isinstance(treatment, ReducedBy):
            changes[field] = tuple(map(_expected, value)) if isinstance(value, tuple) else _expected(value)
        else:
            changes[field] = treatment.expect(record, value)
    return dataclasses.replace(record, **changes)


def _differences(path: str, got: Any, want: Any) -> list[str]:
    """Each field where *got* and *want* differ, by its dotted path (nested records compared field by field)."""
    if dataclasses.is_dataclass(want) and type(got) is type(want):
        return [line for field in dataclasses.fields(want)
                for line in _differences(f"{path}.{field.name}", getattr(got, field.name), getattr(want, field.name))]
    if isinstance(want, tuple) and isinstance(got, tuple) and len(got) == len(want):
        return [line for index, pair in enumerate(zip(got, want)) for line in _differences(f"{path}[{index}]", *pair)]
    return [] if got == want else [f"{path}: read {got!r}, classified as {want!r}"]


@pytest.mark.parametrize("flag", [True, False], ids=["bools-on", "bools-off"])
@pytest.mark.parametrize("place", [True, False], ids=["place-markers", "plain-words"])
@pytest.mark.parametrize("reduction", sorted(REDUCTIONS))
def test_a_filled_record_reduces_exactly_as_classified(reduction, place, flag):
    """Every field filled; the reduction's answer matches the table field by field, nested records included."""
    record = _build(_record_class(REDUCTIONS[reduction]), place=place, flag=flag)
    reduced = getattr(viewer, reduction)(record)
    assert type(reduced) is type(record)
    assert _differences(REDUCTIONS[reduction], reduced, _expected(record)) == []


@pytest.mark.parametrize("tier", TIERS)
def test_a_findings_id_is_kept_only_for_a_public_tier(tier):
    record = dataclasses.replace(_build(models.Finding, place=False, flag=True), tier=tier)
    shown = viewer.finding(record).id
    if tier in viewer.PUBLIC_TIERS:
        assert shown == record.id
    else:
        assert shown != record.id and shown.startswith("local:") and MARK not in shown


@pytest.mark.parametrize("label", sorted(viewer.PERSONAL_FACT_LABELS))
def test_a_fact_whose_label_names_the_person_is_emptied_even_drawn_plain_and_in_plain_words(label):
    """The filled records' labels are markers; each personal label is checked here with a plain-word value (an SSH
    login name, a program's name), drawn plain (not mono): it must not reach the view."""
    fact = models.ShieldEventFact(label=label, value=f"{MARK}-plain", mono=False)
    event = dataclasses.replace(_build(models.ShieldEvent, place=False, flag=True), facts=(fact,))
    assert viewer.shield_event(event).facts[0].value == ""


def test_a_place_marker_never_reaches_a_place_free_or_emptied_field():
    """The table's own sanity: with "/" markers, no field classified away from KEPT reads a marker."""
    for reduction, name in REDUCTIONS.items():
        record = _build(_record_class(name), place=True, flag=True)
        assert _marked_unkept(name, getattr(viewer, reduction)(record)) == [], reduction


def _marked_unkept(name: str, reduced: Any) -> list[str]:
    found = []
    for field, treatment in TABLES[name].items():
        value = getattr(reduced, field)
        if isinstance(treatment, ReducedBy):
            for each in value if isinstance(value, tuple) else (value,):
                found += [f"{field}.{line}" for line in _marked_unkept(treatment.record, each)]
        # a public tier's finding id is kept on purpose (bools-on fills the tier "verified"): checked by its own test
        elif treatment not in (KEPT, PUBLIC_ID) and MARK in repr(value):
            found.append(field)
    return found


# -- 3. every reduction has a table ------------------------------------------------------------------------------------

def _record_classes() -> set[type]:
    return {value for value in vars(models).values() if dataclasses.is_dataclass(value) and isinstance(value, type)}


def test_every_reduction_in_the_viewer_has_a_table():
    """A function of engine.viewer that takes or returns an engine.models record is a reduction: it must be listed in
    REDUCTIONS with the record it reduces (and so be classified field by field above)."""
    records, found = _record_classes(), {}
    for name, function in inspect.getmembers(viewer, inspect.isfunction):
        if function.__module__ != viewer.__name__:
            continue
        hints = typing.get_type_hints(function)
        named = {cls for annotation in hints.values() for cls in _dataclasses_in(annotation) if cls in records}
        if named:
            found[name] = sorted(cls.__name__ for cls in named)
    assert found == {name: [record] for name, record in REDUCTIONS.items()}
    assert set(viewer.__all__) >= set(REDUCTIONS)
