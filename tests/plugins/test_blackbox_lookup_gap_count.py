"""One pause of the threat graph's store is one gap, however many processes meet it (BB-488).

Measured at eb475bcb34 with the dashboard and two other long-running processes: one gap of 50 seconds, met by each at its
own moment, was recorded as a short gap and again as a store that keeps stopping, which is a notification. Every process
here is its own ``LookupHealth`` on one file, as in life; the dashboard re-reads the file on its beat and its alarm looks.
"""

from __future__ import annotations

import itertools

import pytest

from plugins.blackbox import audit
from plugins.blackbox.dashboard import sync_meter
from plugins.blackbox.notify import wording
from plugins.blackbox.ruleset import live
from plugins.blackbox.ruleset.live import health as live_health

alarm = sync_meter.lookup_alarm
START = 1_800_000_000.0
AWAY = "the store did not answer"


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """The dashboard and two agent processes that all saw the store answer; ``run`` plays lookups second by second."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    processes = [live.LookupHealth(tmp_path / "state.json") for _ in range(3)]
    for process in processes:
        process.record(True, now=START)

    def run(events, seconds):
        """*events*: ``{second: [(process, answered), ...]}``; process 0 is the dashboard."""
        for second in range(1, seconds):
            now = START + second
            for process, answered in events.get(second, ()):
                processes[process].record(answered, "" if answered else AWAY, now=now)
            if second % 20 == 0:
                processes[0].reload()
            if second % 5 == 0:
                alarm.check(processes[0].read(), now=now)
        return [row["identifier"] for row in reversed(audit.read_findings(limit=50))]
    run.processes = processes
    return run


def _told() -> list:
    return [row["identifier"] for row in audit.read_findings(limit=50) if wording.finding(row)]


@pytest.mark.parametrize("order", list(itertools.permutations([0, 1, 2])), ids=str)
def test_one_gap_met_by_three_processes_at_their_own_moments_is_one_short_gap(machine, order):
    """Whoever meets it first and whoever ends it first; the last process looks something up again only much later."""
    first, second, last = order
    said = machine({100: [(first, False)], 105: [(second, False)], 130: [(last, False)],
                    150: [(second, True)], 160: [(first, True)], 900: [(last, True)]}, 1000)
    assert said == [alarm.SHORT_GAP_ID] and _told() == []


def test_a_process_idle_since_the_last_gap_does_not_stretch_the_next_one_back_to_it(machine):
    """Its own view still says "away" from the first gap: the next gap, over an hour later, begins when it begins."""
    later = 100 + alarm.KEEPS_STOPPING_SECONDS + 600
    said = machine({100: [(0, False), (1, False)], 150: [(0, True)], later: [(1, False)], later + 40: [(0, True)]}, later + 100)
    assert said == [alarm.SHORT_GAP_ID] * 2 and _told() == []
    assert machine.processes[0].reload().ended_since == START + later


@pytest.mark.parametrize("fails_at, gaps", [(152, [alarm.SHORT_GAP_ID]), (153, [alarm.SHORT_GAP_ID, alarm.KEEPS_STOPPING_ID])],
                         ids=["asked in the gap", "asked after it"])
def test_a_lookup_that_fails_just_after_the_end_opens_a_second_gap_only_when_it_was_asked_after_it(machine, fails_at, gaps):
    """A lookup takes up to two seconds to fail, so one that fails within them was asked while the store was away."""
    assert machine({100: [(0, False), (1, False)], 150: [(0, True)], fails_at: [(1, False)], 170: [(1, True)]}, 200) == gaps


def test_a_store_that_really_stops_again_soon_is_still_told(machine):
    said = machine({100: [(0, False), (1, False)], 150: [(0, True), (1, True)], 600: [(2, False)], 640: [(1, True), (2, True)]}, 700)
    assert said == [alarm.SHORT_GAP_ID, alarm.KEEPS_STOPPING_ID] and _told() == [alarm.KEEPS_STOPPING_ID]


def test_a_real_outage_met_by_three_processes_is_told_once(machine):
    said = machine({100: [(1, False)], 110: [(0, False)], 400: [(2, False)], 900: [(1, True)], 950: [(0, True)], 3000: [(2, True)]}, 6000)
    assert said == [alarm.UNAVAILABLE_ID]


def test_a_store_that_answers_costs_no_read_of_the_file(tmp_path, monkeypatch):
    process = live.LookupHealth(tmp_path / "state.json")
    process.record(True, now=START)
    monkeypatch.setattr(live_health.LookupHealth, "_read_file", lambda _self: pytest.fail("read on the hot path"))
    process.record(True, now=START + 1)
