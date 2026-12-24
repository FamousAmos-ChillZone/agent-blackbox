"""Every number a v1 write reads from its body, on the real dashboard app: never negative, never a fraction where the
contract says integer, never NaN or infinity; refused with a 400 ``invalid_request`` naming the field.

The engine SDK's every-call test found three writes that took a negative number (Network Shield's remote settings'
window and block minutes, the notification lease's seconds, the delivered mark's seq). Every number field of every
v1 write's request record is a count, a time, a port, a length or a sequence: none is negative. The walk below reads
the contract itself (every route with a request record, every integer or number field, nested records and lists
included), so a new write is covered with no list kept by hand (the same walk the query values have,
test_blackbox_dashboard_v1_query_values.py).
"""

from __future__ import annotations

import json

import pytest

from _v1_app import as_plain_program, build_v1

#: What no number field takes: a sign, and the floats that are not finite.
BAD_NUMBERS = (-1, float("nan"), float("inf"))
#: What an integer field also refuses: a fraction.
BAD_INTEGERS = (1.5,)


def _sample(model: type) -> dict:
    """A body every required field of *model* is filled in (a value of its type), the rest left to their defaults."""
    from plugins.blackbox.engine.models.fields.schema import fields_of
    body: dict = {}
    for fact in fields_of(model, inline=True):
        if not fact.required:
            continue
        one = (_sample(fact.inner) if fact.kind == "record" else fact.choices[0] if fact.choices
               else {"str": "x", "int": 1, "float": 1.0, "bool": False, "object": {}, "map": {}}.get(fact.kind, "x"))
        body[fact.name] = [one] if fact.many else one
    return body


def _number_fields(model: type, prefix: str = "") -> list[tuple[str, str, list[str]]]:
    """(the field's param as an error names it, its kind, its path in the body) for every number field of *model*."""
    from plugins.blackbox.engine.models.fields.schema import fields_of
    found = []
    for fact in fields_of(model, inline=True):
        if fact.kind in ("int", "float"):
            found.append((prefix + fact.name + ("[0]" if fact.many else ""), fact.kind, [*prefix.split(".")[:-1], fact.name]))
        elif fact.kind == "record" and not fact.many:
            found += _number_fields(fact.inner, f"{prefix}{fact.name}.")
    return found


def _cases() -> list[tuple[str, str, str, str, list[str], object]]:
    from plugins.blackbox.engine import models
    from plugins.blackbox.engine.contract import ROUTES
    out = []
    for route in ROUTES:
        model = getattr(models, route.request or "", None)
        if route.method != "POST" or model is None:
            continue
        for param, kind, path in _number_fields(model):
            for value in BAD_NUMBERS + (BAD_INTEGERS if kind == "int" else ()):
                out.append((route.path, route.request, param, kind, path, value))
    return out


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _body(model_name: str, path: list[str], value: object, many: bool) -> dict:
    from plugins.blackbox.engine import models
    body = _sample(getattr(models, model_name))
    where = body
    for part in path[:-1]:
        where = where.setdefault(part, {})
    where[path[-1]] = [value] if many else value
    return body


@pytest.mark.parametrize(("route", "record", "param", "kind", "path", "value"), _cases(), ids=lambda value: str(value))
def test_every_number_a_v1_write_reads_refuses_a_sign_a_fraction_where_whole_and_nan(v1, route, record, param, kind,
                                                                                         path, value):
    from fastapi.testclient import TestClient
    as_plain_program(v1)
    client = TestClient(v1.app, base_url=str(v1.client.base_url), raise_server_exceptions=False)
    body = json.dumps(_body(record, path, value, param.endswith("[0]")))   # NaN and Infinity as Python's json writes them
    answer = client.post(route.replace("{id}", "file-shield"), content=body,
                         headers={"X-Blackbox-Token": v1.bearer, "Content-Type": "application/json"})
    assert answer.status_code == 400, (route, param, value, answer.status_code, answer.text[:300])
    error = answer.json()["error"]
    assert (error["code"], error["param"]) == ("invalid_request", param), error


def test_the_walk_reaches_the_three_fields_the_sdk_test_found():
    names = {(record, param) for _route, record, param, _kind, _path, _value in _cases()}
    assert {("RemoteSettingsChange", "brute_force_window_minutes"), ("RemoteSettingsChange", "brute_force_block_minutes"),
            ("LeaseRequest", "seconds"), ("DeliveredMark", "seq")} <= names

