"""Every engine SDK call, given bad input, on the REAL engine (``-m integration``: it serves Blackbox's own app, so the
test VM only). The FakeEngine does not judge what it is sent, so this is where a call's bad input meets the engine's
own checks. Driven from ``plugins/blackbox/sdk/placement.json`` (``test_blackbox_sdk_every_call`` holds the rest).

For each parameter of each call (the Python client's signature; a TypeScript twin follows the same table), the call is
made with each of:

- a value of the wrong type (a word for a number, a switch, a list or a mapping);
- a negative number, and a huge one;
- odd strings: empty, a NUL, a path that climbs (``../../etc/passwd``), 20,000 characters, an emoji.

Held: a wrong type and a negative number are refused (by the client before sending: ``TypeError`` / ``ValueError``, or
by the engine: ``InvalidRequest``, 400), or, for an id, not found (404). Whatever the value, the engine never fails
(no 500) and the client never raises anything but its typed errors.
"""

from __future__ import annotations

import inspect
import re

import pytest

from tests.plugins._blackbox_every_call import CALLS, NOT_MADE, QUICK, ROUTE, arguments, first, kind_of, target

import blackbox
from blackbox import errors

pytestmark = pytest.mark.integration
#: The stream rides out trouble by design (it never raises), and events.on reads in the background.
NOT_HERE = NOT_MADE | {"events.stream"}
ODD = ("", "\x00", "../../etc/passwd", "x" * 20_000, "\U0001F600")
REFUSED = (TypeError, ValueError, errors.InvalidRequest, errors.TooLarge)


def _bad(kind: str) -> list[tuple[str, object]]:
    """(why, value) pairs of bad input for a parameter of *kind*."""
    if kind == "number":
        return [("wrong type", "seven"), ("negative", -1), ("huge", 10 ** 15)]
    if kind == "bool":
        return [("wrong type", "yes")]
    if kind == "list":
        return [("wrong type", "not-a-list")] + [("odd", [each]) for each in ODD[1:3]]
    if kind == "map":
        return [("wrong type", "not-a-map")]
    return [("odd", each) for each in ODD]   # a number is text on the wire too: a word's only bad input is an odd one


def _cases() -> list[tuple[str, str, str, object]]:
    """(call, parameter, why, value) for every parameter of every call."""
    import blackbox.client as client_module
    cases = []
    owner = client_module.Client(None)
    for path in sorted(set(CALLS) - NOT_HERE):
        method = target(owner, path)
        for parameter in list(inspect.signature(method).parameters.values()):
            if parameter.kind in (parameter.VAR_KEYWORD, parameter.VAR_POSITIONAL) or parameter.name in QUICK.get(path, {}):
                continue
            cases += [(path, parameter.name, why, value) for why, value in _bad(kind_of(parameter.annotation))]
    marks = {gap: [pytest.mark.xfail(strict=True, reason=why)] for gap, why in ENGINE_GAPS.items()}
    return [pytest.param(*case, id=f"{case[0]}-{case[1]}-{case[2]}-{n}", marks=marks.get(case[:3], []))
            for n, case in enumerate(cases)]


#: Bad input the engine takes today, each fixed on the engine's side (the release's engine work): held here, so the test
#: turns red (XPASS) the day the fix lands and its mark comes off.
ENGINE_GAPS = {
    ("shields.network.remote.set", "window_minutes", "negative"): "the engine takes a negative window_minutes",
    ("shields.network.remote.set", "block_minutes", "negative"): "the engine takes a negative block_minutes",
    ("notifications.lease", "seconds", "negative"): "the engine takes a negative lease time",
    ("notifications.mark_delivered", "seq", "negative"): "the engine takes a negative delivered sequence",
}
CASES = _cases()


@pytest.fixture(scope="module")
def engine(tmp_path_factory, request):
    from _real_engine import real_engine
    with real_engine(tmp_path_factory.mktemp("real"), request) as home:
        yield home


def _outcome(call) -> tuple[str, str]:
    try:
        first(call())   # a generator's first step is the call
    except REFUSED as refused:
        return "refused", getattr(refused, "param", "") or type(refused).__name__
    except errors.NotFound:
        return "not-found", ""
    except errors.EngineError as failed:
        return ("server-error" if (failed.status or 500) >= 500 else "refused"), failed.message
    except errors.BlackboxError as other:
        return "refused", type(other).__name__   # another typed refusal of the engine's: a scope, a conflict …
    except Exception as crashed:  # health: allow BLE001 -- WHY: what the test looks for is any raw error
        return "crash", f"{type(crashed).__name__}: {crashed}"
    return "answered", ""


@pytest.mark.parametrize("path, parameter, why, value", CASES)
def test_a_call_given_bad_input_is_refused_and_never_fails(path, parameter, why, value, engine):
    bb = blackbox.connect(home=engine, read_retries=0, timeout=40,
                          as_agent="owner" not in ROUTE[CALLS[path]["op"]].scopes)
    method = target(bb, path)
    args, kwargs = arguments(path, CALLS[path], method)
    names = [p.name for p in inspect.signature(method).parameters.values()
             if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    if parameter in names and names.index(parameter) < len(args):
        args[names.index(parameter)] = value
    else:
        kwargs[parameter] = value
    outcome, detail = _outcome(lambda: method(*args, **kwargs))
    assert outcome not in ("server-error", "crash"), (path, parameter, why, outcome, detail)
    if why in ("wrong type", "negative"):
        assert outcome in ("refused", "not-found"), (path, parameter, why, outcome, detail)
