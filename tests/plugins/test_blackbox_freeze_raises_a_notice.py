"""A freeze reaches the person as a notice, not only the Network Shield page (BB-411).

A freeze works in both halves — the network is cut and agents are paused — but its start, its end and any tampering
with it were kept only in the shield's events, never surfaced as a notice. The shield's alerts (``api.alerts``, which
the notifier shows through ``notices.shield_alerts``) merged the watch, remote access and the system watch, but not
the freeze events. Now the freeze events are merged too, each with lock-screen-safe words, so the notifier tells the
person when a freeze starts, ends or is tampered with. The end is a notice in its own right, never "lifecycle".
"""

from __future__ import annotations

import pytest

from plugins.blackbox.shields.network import alert_words, api, notices
from plugins.blackbox.shields.network.ssh_access import events


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    # Isolate the freeze's contribution: the other alert sources read nothing here.
    monkeypatch.setattr(api.watch, "alerts", lambda limit: [])
    monkeypatch.setattr(api.remote_access, "alerts", lambda limit: [])
    monkeypatch.setattr(api.system_alerts, "alerts", lambda limit: [])
    monkeypatch.setattr(notices, "_standing", list)
    return tmp_path


def _told():
    return {alert.kind: alert for alert in notices.shield_alerts()}


def test_a_freeze_and_its_end_each_reach_the_notifier():
    events.keep([{"kind": "freeze_started", "ts": 100.0, "trigger": "threat_connection"},
                 {"kind": "freeze_ended", "ts": 200.0, "by": "you"}])
    rows = {row["kind"]: row for row in api.alerts()}
    assert "freeze-started" in rows and "freeze-ended" in rows, rows
    assert rows["freeze-started"]["severity"] == "critical"

    told = _told()
    start = told["freeze-started"]
    assert start.title == f"{alert_words.TITLE} · " + alert_words.WORDS["freeze-started"][0]
    assert start.text == alert_words.WORDS["freeze-started"][1]
    # Lock-screen safe: the trigger travels only in the detail, never in the title or the shown text.
    assert "threat" not in start.title.lower() and "threat" not in start.text.lower()
    assert "frozen" in start.detail.lower()
    # The end is a notice in its own right, not a "lifecycle" one the person must opt into.
    assert told["freeze-ended"].category != "lifecycle"


def test_tampering_with_the_freeze_reaches_the_notifier():
    events.keep([{"kind": "freeze_tampered", "ts": 50.0, "what": "the firewall rule"}])
    told = _told()
    assert "freeze-tampered" in told
    assert told["freeze-tampered"].text == alert_words.WORDS["freeze-tampered"][1]
    assert "firewall" not in told["freeze-tampered"].text.lower()   # the changed rule is in the detail only


def test_one_freeze_event_is_one_notice():
    events.keep([{"kind": "freeze_started", "ts": 300.0, "trigger": "threat_connection"}])
    starts = [alert for alert in notices.shield_alerts() if alert.kind == "freeze-started"]
    assert len(starts) == 1   # keyed on its time, so a freeze is told once, not on every read
