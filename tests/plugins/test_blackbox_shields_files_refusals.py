"""The plugin's side of the helper's live sandbox refusals (G21.1; LOOP-001 cycle 39;
``shields/files/refusals.py``).

The watch-plan announces ``event_kinds: ["sandbox_refusal"]``, and only then does the helper send the
kind (LES-226). The file-report records each refusal on the agent its pid belongs to. One inside a
protected item is skipped, because ``denied`` already reports it. A malformed refusal, or an event of
a kind this plugin does not read, is dropped and counted, and never fails the batch that carries
real changes. Red on the base 7a270445e3: no announcement, and a sandbox_refusal event failed the
whole report with 400.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from plugins.blackbox import audit
from plugins.blackbox.shields import helper_link
from plugins.blackbox.shields.files import api, changes, mode as files_mode, refusals

VAULT = "~/Documents/BlackboxVault"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    changes.reset()
    return tmp_path


@pytest.fixture
def recorded(monkeypatch):
    seen: list[tuple] = []
    monkeypatch.setattr(audit, "record_for", lambda recorder, event, findings, detail: seen.append((recorder, event, findings, detail)))
    return seen


def _refusal(**fields):
    return {"kind": "sandbox_refusal", "ts": 50, "program": "curl", "pid": 4242, "refused": "internet", **fields}


def test_the_watch_plan_announces_the_refusal_kind(monkeypatch):
    monkeypatch.setattr(api, "_sync_sandbox", lambda: None)
    monkeypatch.setattr(helper_link, "signed", lambda plan, params: plan)
    plan = api.watch_plan(None, {})
    assert plan["event_kinds"] == ["sandbox_refusal"]


def test_a_refusal_outside_protected_items_is_recorded_on_the_agent_its_pid_belongs_to(home, recorded):
    owner = SimpleNamespace(instance="inst-1", agent="codex")
    kept = changes.record([_refusal(host="93.184.216.34:443")], files_mode.build(True, protected=(VAULT,)), now=100,
                          owner_of_pid=lambda pid: owner if pid == 4242 else None)
    assert kept == [], "a refusal is not a file change"
    assert len(recorded) == 1
    _recorder, event, findings, detail = recorded[0]
    assert event == "sandbox_deny" and detail["agent"] == "codex" and detail["session_id"] == "inst-1"
    assert findings[0]["matched"] == "internet" and "93.184.216.34:443" in findings[0]["title"]


def test_a_refusal_inside_a_protected_item_is_left_to_denied(home, recorded):
    inside = str(home / "Documents/BlackboxVault/notes.txt")
    changes.record([_refusal(refused="protected", path=inside)], files_mode.build(True, protected=(VAULT,)), now=100)
    assert recorded == [], "never twice: the denied stream reports it"


def test_an_unknown_kind_or_a_malformed_refusal_never_fails_the_batch(home, recorded):
    kept = changes.record([{"path": str(home / "Downloads/new.dmg"), "kind": "created", "ts": 11},
                           {"path": "/x", "kind": "exploded"},
                           _refusal(refused="NOT A LABEL"),
                           _refusal(host="bad\nhost")], files_mode.build(True), now=100)
    assert [c.kind for c in kept] == ["created"], "the real change is kept"
    assert changes.unknown_kinds.get("exploded") == 1
    assert refusals.dropped >= 2 and recorded == []
