"""The SDK's read retries honour the engine's wait and spread their own (the industry benchmark's "Retry-After and
jitter"; both clients in the conformance suite's ``reads_wait_as_the_engine_asks``). Contracts, on the Python client:

* a ``Retry-After`` header is read as whole seconds from 0 to a day; a date, a negative, huge or text value names no
  wait (the client then uses its own backoff);
* without a named wait, the pause before retry *n* is a random wait from 0 up to the doubled backoff, capped
  (``MAX_BACKOFF``): full jitter, so clients turned away together do not return together;
* a named wait is waited exactly; one that would pass ``retry_budget`` is the error at once (``retry_after`` set).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

from blackbox import client, errors, transport


@pytest.mark.parametrize(("header", "wait"), [("3", 3.0), ("0", 0.0), (" 120 ", 120.0), ("86400", 86400.0),
                                              ("86401", None), ("-1", None), ("1.5", None), ("soon", None),
                                              ("Wed, 21 Oct 2026 07:28:00 GMT", None), ("", None), (None, None)])
def test_a_retry_after_header_is_whole_seconds_up_to_a_day(header, wait):
    assert transport.retry_after(header) == wait


def test_the_backoff_is_full_jitter_up_to_the_doubled_backoff_and_capped(monkeypatch):
    asked = []
    monkeypatch.setattr(errors.random, "uniform", lambda low, high: asked.append((low, high)) or high / 2)
    failure = errors.EngineUnavailable("busy", retryable=True)
    waits = [errors.pause_before_retry(failure, attempt, client.ClientOptions(retry_backoff=1.0).retry_backoff)
             for attempt in range(4)]
    assert asked == [(0.0, 1.0), (0.0, 2.0), (0.0, client.MAX_BACKOFF), (0.0, client.MAX_BACKOFF)]
    assert waits == [0.5, 1.0, client.MAX_BACKOFF / 2, client.MAX_BACKOFF / 2]


def test_a_named_wait_is_waited_exactly_and_never_jittered(monkeypatch):
    monkeypatch.setattr(errors.random, "uniform", lambda *_a: pytest.fail("a named wait is not jittered"))
    failure = errors.RateLimited("slow down", retry_after=7.0)
    assert errors.pause_before_retry(failure, 0, client.ClientOptions().retry_backoff) == 7.0


def test_the_budget_is_an_option_and_never_negative():
    assert client.ClientOptions().retry_budget == 10.0
    with pytest.raises(ValueError):
        client.ClientOptions(retry_budget=-1)
