"""A freeze reaches the person as a notice — with Network Shield off, and again after an upgrade (BB-411).

A freeze works whether or not Network Shield is engaged (SSH access and the freeze are not switched off with the
shield — an organisation's machine's default), and it is kept only in the shield's events. So the notice must not
wait on the shield's switch, and a freeze still in force after an upgrade must be announced to the fresh notifier.

Contracts:
* the freeze is offered to the notifier WHATEVER the switch (``Shield.always_alerts`` -> ``shields.alerts``); the
  shield's other alerts stay behind the switch;
* it is told once whether the shield is on or off (de-duplicated by key);
* a freeze in force now survives the notifier's cold start (``notify.wording.TOLD_AT_START``), so a still-frozen
  machine is announced again after an upgrade; a bare freeze EVENT (an old "lifted") does not.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import shields
from plugins.blackbox.kernel import settings
from plugins.blackbox.notify import wording
from plugins.blackbox.notify.sources import Collector
from plugins.blackbox.shields.network import alert_words, notices
from plugins.blackbox.shields.network.ssh_access import events
from plugins.blackbox.shields.network.ssh_access.model import FreezeState

FROZEN = FreezeState(frozen=True, freeze_id="frz-1", level="trusted", by="local", reason="test",
                     trigger="threat_connection", since=100.0, auto_release_at=0.0, organisation="", in_effect=True)
NOT_FROZEN = FreezeState(frozen=False, freeze_id="", level="trusted", by="local", reason="", trigger="",
                         since=0.0, auto_release_at=0.0, organisation="", in_effect=False)


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    return tmp_path


def _freeze(monkeypatch, state=FROZEN):
    monkeypatch.setattr(notices, "freeze_state", lambda *a, **k: state)


def _kinds(alerts):
    return [alert.kind for alert in alerts]


def test_the_freeze_is_offered_whatever_the_switch_but_the_rest_stays_behind_it(monkeypatch):
    """Item 1: Network Shield off, a freeze in force and a standing sudo alert set. shields.alerts() (what the
    notifier reads) has the freeze; the sudo alert, which is behind the switch, is not."""
    _freeze(monkeypatch)
    monkeypatch.setattr(notices.system_report, "snapshot", lambda: {"at": 5.0, "posture": {"passwordless_sudo": "yes"}})
    kinds = _kinds(shields.alerts(limit=100))
    assert "freeze-started" in kinds, kinds                 # the freeze reaches the notifier with the shield off
    assert "passwordless-sudo" not in kinds, kinds          # the shield's other alerts stay behind the switch


def test_the_freeze_is_told_once_when_the_shield_is_on(monkeypatch):
    """Item 1, the other way: with the shield on the freeze is offered by both paths; it is de-duplicated to one."""
    assert settings._persist({"shields": {"network-shield": {"enabled": True}}})
    shields.reload_registry()
    _freeze(monkeypatch)
    assert _kinds(shields.alerts(limit=100)).count("freeze-started") == 1


def test_shield_alerts_leaves_the_freeze_out_and_freeze_alerts_carries_it(monkeypatch):
    """The split that avoids a double notice: shield_alerts (behind the switch) omits the freeze kinds; freeze_alerts
    (offered whatever the switch) carries the freeze in force, lock-screen safe."""
    _freeze(monkeypatch)
    events.keep([{"kind": "freeze_tampered", "ts": 50.0, "what": "the firewall rule"}])
    assert "freeze-started" not in _kinds(notices.shield_alerts())
    freeze = {alert.kind: alert for alert in notices.freeze_alerts()}
    assert "freeze-started" in freeze and "freeze-tampered" in freeze
    start = freeze["freeze-started"]
    assert start.key == "network:freeze-in-force:frz-1"     # keyed on the freeze, so told once / survives a restart
    assert start.text == alert_words.WORDS["freeze-started"][1]
    assert "threat" not in start.title.lower() and "threat" not in start.text.lower()   # lock-screen safe
    assert "threat connection" in start.detail                                          # the trigger is in-app only


def test_a_freeze_in_force_survives_the_notifiers_cold_start(monkeypatch):
    """Item 2: the notifier's first reading only learns (a dashboard start is not news), EXCEPT a freeze still in
    force — so a machine frozen across an upgrade is announced to the fresh notifier. A bare 'lifted' event is not."""
    _freeze(monkeypatch)
    ended = notices._alert({"kind": "freeze-ended", "ts": 9.0, "severity": "high", "text": "The freeze was lifted."})
    collector = Collector(read_alerts=lambda: notices.freeze_alerts() + [ended],
                          read_findings=list, read_live=dict,
                          read_owners=lambda: (lambda row: None), read_asks=list)
    first = collector.collect(now=1000.0)
    kinds = [notice.kind for notice in first]
    assert "shield:freeze-started" in kinds, kinds          # the still-in-force freeze is announced on a cold start
    assert "shield:freeze-ended" not in kinds, kinds        # a bare past event is not re-announced
    assert "shield:freeze-started" in wording.TOLD_AT_START


def test_no_freeze_no_in_force_alert(monkeypatch):
    """When nothing is frozen, freeze_alerts offers no in-force alert."""
    _freeze(monkeypatch, NOT_FROZEN)
    assert "freeze-started" not in _kinds(notices.freeze_alerts())
