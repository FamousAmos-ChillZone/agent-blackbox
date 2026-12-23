"""The companion app is held to the program the person confirmed: its own certificate, pinned at the first pairing.

S4 (DEC-317, DEC-316, DEC-314): a key alone does not say which program sends it. The dashboard's token is handed to
any loopback client, so a program that once saw the person confirm a pairing could pair a key of its own later, or
answer with a key it stole. Where apps are pinned (macOS), the first pairing the person confirmed pins the
program that sent it; every later pairing and every answer must come from that program:

* the same pinned app pairs again after a restart without asking the person;
* an app signed with another certificate is a new identity: held for the person, never silently re-pinned;
* another program's later key or answer is refused and recorded HIGH, even with a valid proof;
* a program that could not be checked is never trusted.

These tests drive the store with a stand-in for the signature check (the real one is
``test_blackbox_code_signing_pinned.py``), keeping the pin in a temp home.
"""

from __future__ import annotations

import json
from typing import Optional

import pytest

from plugins.blackbox.approvals import companion, store as store_mod
from plugins.blackbox.approvals.companion import Caller, CompanionPin
from plugins.blackbox.approvals.store import Approvals, answer_message, pair_message, sign
from plugins.blackbox.kernel.code_signing.pinned import PinnedApp

APP = "/Applications/Companion.app"
OTHER = "/tmp/not-the-app"
RESIGNED = "/Applications/Companion-resigned.app"
COMPANION = PinnedApp("com.example.companion", "a" * 64, "b" * 40)
#: The same app signed with a new key: same identifier, another certificate.
NEW_CERTIFICATE = PinnedApp("com.example.companion", "c" * 64, "d" * 40)
PROGRAMS = {APP: COMPANION, RESIGNED: NEW_CERTIFICATE, OTHER: PinnedApp("org.example.other", "e" * 64, "f" * 40)}
FIRST_KEY, SECOND_KEY, PROGRAMS_KEY = bytes([1] * 32), bytes([2] * 32), bytes([7] * 32)


class StandIn(CompanionPin):
    """The real pin file in *home*; each program's signature read from :data:`PROGRAMS` (``unreadable``: none can
    be checked), and every alarm kept."""

    def __init__(self, home, unreadable: bool = False) -> None:
        super().__init__(home=lambda: home)
        self.unreadable, self.alarms = unreadable, []
        self.alarm = lambda program, why: self.alarms.append((program, why))

    def caller(self, program: Optional[str]) -> Caller:
        if not program:
            return Caller("", enforced=True)
        saved, identity = self.saved(), None if self.unreadable else PROGRAMS.get(program)
        holds = None if self.unreadable or saved is None else identity == saved
        return Caller(program, True, identity, holds)


@pytest.fixture
def pins(tmp_path):
    return StandIn(tmp_path)


def _first_pairing(store: Approvals, key: bytes, program: str) -> bool:
    """The app's first pairing: held, confirmed by the person (their password, or ``blackbox approve``), sent again."""
    held = store.hold_pair(key.hex())
    assert held is not None and store.approve_confirmed(held.id)
    return store.pair(key.hex(), caller=store.companion.caller(program))


def _paired(pins: StandIn) -> Approvals:
    store = Approvals(companion=pins)
    assert _first_pairing(store, FIRST_KEY, APP)
    return store


def test_the_first_pairing_the_person_confirmed_pins_the_program_that_sent_it(pins):
    _paired(pins)
    assert pins.saved() == COMPANION
    saved = pins._path()
    assert json.loads(saved.read_text(encoding="utf-8")) == {
        "identifier": "com.example.companion", "leaf_sha1": "b" * 40, "leaf_sha256": "a" * 64}
    assert saved.stat().st_mode & 0o777 == 0o600


def test_a_confirmed_first_pairing_from_a_program_whose_signature_can_not_be_read_pins_nothing(tmp_path):
    pins = StandIn(tmp_path, unreadable=True)
    store = Approvals(companion=pins)
    assert not _first_pairing(store, FIRST_KEY, APP)
    assert not store.paired() and pins.saved() is None
    assert pins.alarms and pins.alarms[0][0] == APP


def test_after_a_restart_the_pinned_app_pairs_again_without_asking_the_person(pins):
    _paired(pins)
    restarted = Approvals(companion=pins)   # a new dashboard run: no key in memory, the pin on disk
    assert restarted.pair(SECOND_KEY.hex(), caller=pins.caller(APP))
    assert restarted.paired() and restarted.waiting() == []


def test_after_a_restart_another_program_is_held_for_the_person_not_paired(pins):
    _paired(pins)
    restarted = Approvals(companion=pins)
    assert not restarted.pair(PROGRAMS_KEY.hex(), caller=pins.caller(OTHER))
    assert not restarted.paired()
    assert restarted.hold_pair(PROGRAMS_KEY.hex()) is not None   # what the pairing route does next
    assert pins.saved() == COMPANION


def test_an_app_signed_with_a_new_certificate_is_held_for_the_person_and_re_pinned_only_once_they_confirm(pins):
    """The PM's addition to S4: a re-signed build with a new key is a new identity, never silently re-pinned."""
    store = _paired(pins)
    proof = sign(FIRST_KEY, pair_message(SECOND_KEY.hex()))
    assert not store.pair(SECOND_KEY.hex(), proof, caller=pins.caller(RESIGNED))
    assert pins.saved() == COMPANION and pins.alarms
    held = store.hold_pair(SECOND_KEY.hex(), proof)
    assert held is not None and held.reasons[0].startswith(store_mod.REPIN_REASON)
    assert not store.pair(SECOND_KEY.hex(), proof, caller=pins.caller(RESIGNED))   # still not confirmed
    assert store.approve_confirmed(held.id)
    assert store.pair(SECOND_KEY.hex(), proof, caller=pins.caller(RESIGNED))
    assert pins.saved() == NEW_CERTIFICATE


def test_a_re_pin_is_held_only_with_the_paired_keys_proof(pins):
    store = _paired(pins)
    assert store.hold_pair(PROGRAMS_KEY.hex(), "00") is None
    assert store.hold_pair(PROGRAMS_KEY.hex()) is None


def test_the_pinned_app_relaunching_with_a_fresh_key_pairs_it_with_the_old_keys_proof(pins):
    store = _paired(pins)
    assert store.pair(SECOND_KEY.hex(), sign(FIRST_KEY, pair_message(SECOND_KEY.hex())), caller=pins.caller(APP))
    assert pins.alarms == []


def test_another_program_with_a_valid_proof_can_not_pair_a_key_and_is_recorded(pins):
    """A program that stole the app's key makes a valid proof: the program, not the proof, gives it away."""
    store = _paired(pins)
    assert not store.pair(PROGRAMS_KEY.hex(), sign(FIRST_KEY, pair_message(PROGRAMS_KEY.hex())), caller=pins.caller(OTHER))
    held = store.hold("/api/settings", b'{"mode":"audit"}', ["Switch from Block to Audit mode"])
    assert store.answer(held.id, True, sign(FIRST_KEY, answer_message("approve", held)), caller=pins.caller(APP))
    assert [program for program, _why in pins.alarms] == [OTHER]


def test_an_answer_from_another_program_is_refused_and_recorded_even_with_a_valid_proof(pins):
    store = _paired(pins)
    held = store.hold("/api/settings", b'{"mode":"audit"}', ["Switch from Block to Audit mode"])
    proof = sign(FIRST_KEY, answer_message("approve", held))
    assert not store.answer(held.id, True, proof, caller=pins.caller(OTHER))
    assert not store.answer(held.id, True, proof, caller=pins.caller(""))   # no program could be told
    assert [program for program, _why in pins.alarms] == [OTHER, ""]
    assert store.state(held.id) == store_mod.WAITING
    assert store.answer(held.id, True, proof, caller=pins.caller(APP))


def test_an_answer_whose_program_could_not_be_checked_is_never_trusted(tmp_path):
    store = _paired(StandIn(tmp_path))
    held = store.hold("/api/settings", b"{}", ["x"])
    store.companion = StandIn(tmp_path, unreadable=True)   # codesign timed out this time
    assert not store.answer(held.id, True, sign(FIRST_KEY, answer_message("approve", held)), caller=store.companion.caller(APP))


def test_where_nothing_is_pinned_the_keys_proof_alone_decides(pins):
    store = Approvals(companion=pins)
    unpinned = Caller(OTHER, enforced=False)
    held = store.hold_pair(FIRST_KEY.hex())
    assert store.approve_confirmed(held.id) and store.pair(FIRST_KEY.hex(), caller=unpinned)
    assert pins.saved() is None and pins.alarms == []
    change = store.hold("/api/settings", b"{}", ["x"])
    assert store.answer(change.id, True, sign(FIRST_KEY, answer_message("approve", change)), caller=unpinned)


@pytest.mark.parametrize("text", [
    "not json",
    json.dumps(["a list"]),
    json.dumps({"identifier": 'com.example" or anchor apple', "leaf_sha256": "a" * 64, "leaf_sha1": "b" * 40}),
    json.dumps({"identifier": "com.example.companion", "leaf_sha256": "A" * 64, "leaf_sha1": "b" * 40}),
    json.dumps({"identifier": "com.example.companion", "leaf_sha256": "a" * 64}),
])
def test_a_pin_file_that_can_not_be_read_whole_pins_nothing(pins, text):
    """Then the next first pairing asks the person again: an unreadable pin never trusts anyone."""
    pins._path().write_text(text, encoding="utf-8")
    assert pins.saved() is None


def test_the_real_strategy_pins_nothing_where_the_system_reads_no_certificates(monkeypatch, tmp_path):
    monkeypatch.setattr(companion.code_signing.pinned, "SUPPORTED", False)
    assert CompanionPin(home=lambda: tmp_path).caller(APP) == Caller(APP, enforced=False)


def test_the_real_strategy_checks_a_program_against_the_saved_pin(monkeypatch, tmp_path):
    monkeypatch.setattr(companion.code_signing.pinned, "SUPPORTED", True)
    monkeypatch.setattr(companion.code_signing.pinned, "pin_of", lambda program: COMPANION if program == APP else None)
    monkeypatch.setattr(companion.code_signing.pinned, "holds", lambda program, pin: program == APP and pin == COMPANION)
    pins = CompanionPin(home=lambda: tmp_path)
    assert pins.caller(APP) == Caller(APP, True, COMPANION, None)   # nothing pinned yet: never trust
    assert pins.caller(None) == Caller("", enforced=True)
    pins.save(COMPANION)
    assert pins.caller(APP).holds is True and pins.caller(OTHER).holds is False


# ------------------------------------------------------------- the dashboard's side

def test_the_dashboard_records_a_refused_program_high(monkeypatch, pins):
    from fastapi import FastAPI

    from plugins.blackbox import audit
    from plugins.blackbox.dashboard import approval_routes
    recorded = []
    monkeypatch.setattr(audit, "record", lambda **entry: recorded.append(entry))
    store = Approvals(companion=pins)
    approval_routes.register(FastAPI(), store=store)
    store.companion.alarm(OTHER, "an answer from a program that is not the pinned companion app")
    [entry] = recorded
    assert entry["findings"][0]["severity"] == "high" and entry["detail"]["program"] == OTHER


@pytest.mark.parametrize("asker, program", [
    ({"pid": 41, "program": APP + "/Contents/MacOS/Companion"}, APP),
    ({"pid": 41, "program": APP + "/Contents/MacOS/Companion", "agent": "claude-code"}, ""),
    ({"pid": 41, "program": APP + "/Contents/MacOS/Companion", "read": False}, ""),
    ({"pid": 41, "program": APP + "/Contents/MacOS/Companion", "automated": "DYLD_INSERT_LIBRARIES"}, ""),
    ({"pid": 0, "program": ""}, ""),
])
def test_the_dashboard_checks_the_program_behind_the_connection_and_never_an_agents(monkeypatch, pins, asker, program):
    """An agent's process (or one whose parents could not be read) is checked as no program at all (DEC-314)."""
    from plugins.blackbox.agent_hooks import Asker
    from plugins.blackbox.dashboard import approval_routes, session_gate
    fields = {"signer": "", "agent": "", **asker}
    monkeypatch.setattr(session_gate, "asker_of", lambda _request: Asker(**fields))
    assert approval_routes._caller(object(), Approvals(companion=pins)).program == program
