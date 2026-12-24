"""Every closed record place (``kernel.protected_defaults.CLOSED_RECORDS``: every agent's timelines and kept prompts,
and the engine's event log) reaches the Linux agent sandbox's profile as a HIDDEN folder, through the generic policy's
protected places, from the ONE kernel definition (LES-137; review, 1.10 whole-branch, security 10 and E1). Missing
when the policy is built (a first run), each is hidden all the same: the protected places name it whether or not it
exists. No Linux-only step; the effect on a real kernel is ``test_blackbox_linux_agent_records_live.py``.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile

PLACES = [pytest.param(place, id="/".join(place)) for place in protected_defaults.CLOSED_RECORDS]


def _hidden(tmp_path, monkeypatch, make: tuple[str, ...] = ()) -> tuple[list[str], os.PathLike]:
    home = tmp_path / "home"
    records = home / ".hermes" / "blackbox"
    if make:
        records.joinpath(*make).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(records))
    monkeypatch.setattr(probe, "probe", lambda *_args: {"placeholders": True})
    lines = profile.render(sandbox.policy(ShieldMode(enabled=True)), home=str(home), runtime="/run/user/1000").splitlines()
    return lines, records


def test_the_closed_records_name_the_timelines_and_the_event_log():
    assert protected_defaults.AGENT_TIMELINES in protected_defaults.CLOSED_RECORDS
    assert protected_defaults.AGENT_EVENTS in protected_defaults.CLOSED_RECORDS


@pytest.mark.parametrize("place", PLACES)
def test_the_linux_profile_hides_each_closed_record_place(tmp_path, monkeypatch, place):
    lines, records = _hidden(tmp_path, monkeypatch, make=place)
    assert f"hide-dir {os.path.realpath(records.joinpath(*place))}" in lines


@pytest.mark.parametrize("place", PLACES)
def test_a_place_missing_when_the_policy_is_built_is_hidden_all_the_same(tmp_path, monkeypatch, place):
    lines, records = _hidden(tmp_path, monkeypatch)
    assert f"hide-dir {os.path.realpath(records.joinpath(*place))}" in lines
