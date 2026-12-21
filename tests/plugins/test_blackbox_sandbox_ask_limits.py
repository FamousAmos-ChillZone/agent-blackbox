"""How often one agent may ask the person, per agent instance (security review A3; DEC-257: one prompt per new kind
of action, never a flood).

An agent naming item after item, or host after host, must not fill the person's screen, nor take the questions other
agents need:

* per agent instance and permission: at most :data:`requests.MAX_OPEN_PER_ASKER` open requests and
  :data:`requests.MAX_NEW_PER_MINUTE` new ones a minute; another instance asks as before;
* after :data:`requests.DENIED_TARGETS` targets denied or left unanswered, the whole permission cools for that
  instance, and the person reads ONE summary ("asked for 14 …") instead of more questions;
* a denial keeps its cool-down until it expires: a flood of other denials never ends it early (it refuses new
  questions instead, failing closed).
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox.shields.files import api
from plugins.blackbox.shields.files.sandbox.permissions import requests

ITEMS = "keychain-items"
T0 = 1_000_000.0


@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    requests.reset()
    yield
    requests.reset()


def _ask(target, instance="claude-code:s1", now=T0, agent="claude-code"):
    return requests.raise_request(ITEMS, agent, instance, "", f"security find-generic-password -s {target}", now=now, target=target)


def _deny(request, now=T0):
    requests.take(request.id)
    requests.keep_blocked(request, now=now)


def test_one_instance_has_at_most_a_few_open_requests_per_permission_and_others_still_ask():
    opened = [_ask(f"item-{n}", now=T0 + 61 * n) for n in range(requests.MAX_OPEN_PER_ASKER + 2)]
    assert sum(1 for each in opened if each) == requests.MAX_OPEN_PER_ASKER
    assert _ask("item-x", instance="codex:s9", agent="codex", now=T0 + 400) is not None


def test_one_instance_raises_at_most_a_few_new_requests_a_minute():
    opened = [_ask(f"item-{n}", now=T0 + n) for n in range(requests.MAX_NEW_PER_MINUTE + 1)]
    assert sum(1 for each in opened if each) == requests.MAX_NEW_PER_MINUTE
    for each in opened:
        if each:
            requests.take(each.id)
    assert _ask("item-later", now=T0 + 61) is not None


def test_a_flood_from_one_instance_never_takes_the_questions_other_agents_need():
    for n in range(200):
        _ask(f"flood-{n}", instance=f"claude-code:s{n % 3}", now=T0 + n)
    assert _ask("real", instance="gemini-cli:g1", agent="gemini-cli", now=T0 + 201) is not None


def test_after_a_few_denied_targets_the_whole_permission_cools_with_one_summary():
    start = time.time() - 600   # the read uses the real clock: the denials happen in the last ten minutes
    for n in range(requests.DENIED_TARGETS):
        _deny(_ask(f"item-{n}", now=start + 61 * n), now=start + 61 * n + 1)
    later = start + 61 * requests.DENIED_TARGETS
    assert _ask("item-new", now=later) is None
    assert _ask("item-newer", now=later + 61) is None
    assert _ask("item-x", instance="codex:s9", agent="codex", now=later) is not None
    [held] = api.API.reads["permission-requests"](None, {})["held_back"]
    assert held["agent"] == "claude-code" and held["permission"] == ITEMS and held["asked"] == requests.DENIED_TARGETS + 2
    assert "asked for 5" in held["text"]


def test_a_denial_keeps_its_cool_down_through_a_flood_of_other_denials():
    _deny(_ask("kept"), now=T0)
    for n in range(400):
        request = _ask(f"other-{n}", instance=f"bot:{n}", agent="", now=T0 + 1)
        if request:
            _deny(request, now=T0 + 1)
    assert _ask("kept", now=T0 + 100) is None
    assert requests.state("claude-code:s1", ITEMS, "kept", now=T0 + 100) == requests.COOLING
