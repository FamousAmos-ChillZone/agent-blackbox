"""The packages' public entries the engine's v1 handlers call (engine SDK inside track I1; the PM's decision
2026-12-21): each lifted out of a dashboard handler with NO behaviour change — the old route answers exactly
what the entry gives.

Contracts (one block per entry):
- ``attach.agents()``: every agent target Blackbox can attach to, as ``/api/attach-targets`` lists them (a
  Hermes and an OpenClaw row even when neither is found, with the reason); ``attach.AgentRescan`` is the
  dashboard's sweep, now owned by ``attach``.
"""

from __future__ import annotations

import pytest

from _blackbox_loader import load_blackbox


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    from fastapi.testclient import TestClient
    app = load_blackbox("dashboard.server").create_app()
    return TestClient(app, base_url="http://127.0.0.1:9700")   # never `with` (LES-PENDING-c7e5f0)


# -- attach ---------------------------------------------------------------------------------------------------
def test_attach_agents_lists_both_kinds_even_when_none_is_found(monkeypatch):
    attach = load_blackbox("attach")
    monkeypatch.setattr(attach, "attach_all", lambda **_: {})
    rows = attach.agents()
    assert [(row["kind"], row["available"], bool(row["disabled_reason"])) for row in rows] == [
        ("hermes", False, True), ("openclaw", False, True)]


def test_attach_agents_marks_each_found_target(monkeypatch):
    attach = load_blackbox("attach")
    found = {"hermes": [{"kind": "hermes", "target": "/h"}], "openclaw": [{"kind": "openclaw", "target": "", "error": "x"}]}
    monkeypatch.setattr(attach, "attach_all", lambda hermes=True, openclaw=True, **_: {
        key: [dict(row) for row in rows] for key, rows in found.items() if (hermes if key == "hermes" else openclaw)})
    monkeypatch.setattr(attach, "is_protected", lambda row: row["target"] == "/h")
    rows = attach.agents()
    assert [(row["kind"], row["protected"], row["available"]) for row in rows] == [
        ("hermes", True, True), ("openclaw", False, False)]
    assert rows[1]["disabled_reason"] == "x"


def test_the_attach_targets_route_answers_what_the_entry_gives(client, monkeypatch):
    attach = load_blackbox("attach")
    monkeypatch.setattr(attach, "attach_all", lambda **_: {})
    assert client.get("/api/attach-targets").json() == {"targets": attach.agents()}


def test_the_dashboards_rescan_is_attachs():
    assert load_blackbox("dashboard.agent_coverage_routes").AgentRescan is load_blackbox("attach").AgentRescan
