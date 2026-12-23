"""The desktop Graph page's reads through v1 (DEC-298: a screen moves onto v1 only whole).

The Graph page draws how much of the verified graph this node holds from the dashboard's old
``GET /api/verified-sync``. Contracts of ``GET /api/v1/threats`` (``threats.status``) for it:
- the owner reads the meter's numbers on ``ThreatStatus``: ``downloaded_assets``, ``compiled_assets``,
  ``graph_assets``, ``downloaded_triples``, ``percent_downloaded``, ``phase_text`` and ``lookups``
  (``state``, ``label``, ``text``: where a verified check's answer comes from right now);
- an agent and an unidentified caller read none of them (null): they say what this machine holds;
- v1 and the dashboard's own route show the SAME reading (``sync.meter``'s process reader): one node count per
  process, never two;
- the owner reads each tier's sync progress (``sync_progress.public`` / ``.community``: ``count``, ``state``,
  ``label``) and ``community_version``, from the code the dashboard's ``/api/graph-status`` reads; no one else does.
Red on the branch before ``ThreatStatus`` carried the meter.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

METER_FIELDS = ("downloaded_assets", "compiled_assets", "graph_assets", "downloaded_triples", "percent_downloaded",
                "phase_text", "lookups")


def _reading():
    meter = load_blackbox("sync.meter")
    ruleset = load_blackbox("ruleset")
    reading = meter.build_sync_meter(downloaded=ruleset.DownloadTotals(assets=281, triples=91_000), pending=2_534,
                                     compiled_assets=281, verified_rules=2_616_240, checked_at="2026-12-23 02:34:00")
    reading.lookups.update({"state": "live", "label": "Live from graph",
                            "text": "Verified checks are answered live from the graph on this node."})
    return reading


class _Reader:
    def __init__(self):
        self.reads = 0

    def reading(self, load_config, node_reachable, verified_rules):
        self.reads += 1
        found = _reading()
        from dataclasses import replace
        return replace(found, phase="downloading", phase_text="Downloading the verified graph: 281 of 2,815 assets.")


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    found = build_v1(tmp_path, monkeypatch)
    found.reader = _Reader()
    monkeypatch.setattr(load_blackbox("sync.meter"), "shared_reader", lambda: found.reader)
    return found


def _status(v1, *, owner):
    as_plain_program(v1)
    return v1.client.get("/api/v1/threats", headers={"X-Blackbox-Token": v1.bearer} if owner else {})


def test_the_owner_reads_how_much_of_the_verified_graph_this_node_holds(v1):
    answer = _status(v1, owner=True)
    assert answer.status_code == 200, answer.text
    status = answer.json()
    assert (status["downloaded_assets"], status["compiled_assets"], status["graph_assets"]) == (281, 281, 2_815)
    assert status["downloaded_triples"] == 91_000 and status["percent_downloaded"] == 10.0
    assert status["phase_text"] == "Downloading the verified graph: 281 of 2,815 assets."
    assert status["lookups"] == {"state": "live", "label": "Live from graph",
                                 "text": "Verified checks are answered live from the graph on this node."}


def test_an_agent_and_an_unidentified_caller_read_none_of_the_meter(v1):
    as_agent(v1)
    for answer in (v1.client.get("/api/v1/threats"), _status(v1, owner=False)):
        assert answer.status_code == 200, answer.text
        status = answer.json()
        assert all(status.get(name) is None for name in METER_FIELDS), status
        assert "state" in status and "verified_rules" in status
    assert v1.reader.reads == 0, "a caller who may not see the meter does not make it read the node"


def test_v1_and_the_dashboards_route_show_the_same_reading(tmp_path, monkeypatch):
    found = build_v1(tmp_path, monkeypatch)
    meter = load_blackbox("sync.meter")
    shared = meter.shared_reader()
    monkeypatch.setattr(meter, "read_sync_meter", lambda cfg, **_: _reading())
    monkeypatch.setattr(meter, "CACHE_SECONDS", 3600.0)
    route = load_blackbox("dashboard.sync_meter")._READER.handler()   # what GET /api/verified-sync answers
    status = _status(found, owner=True).json()
    assert meter.shared_reader() is shared, "the dashboard registered its reader as the process's"
    assert (status["downloaded_assets"], status["graph_assets"]) == (route["downloaded_assets"], route["graph_assets"])


# ---------------------------------------------- each tier's sync progress (the Graph page, the Overview)
#
# The Graph page and the Overview draw each tier's count, state and label and reload the community tab when the
# community version moves, from the old GET /api/graph-status. v1 reads the same code (sync.meter.graph_progress).

def _progress(*_args, **_kwargs):
    return {"public": 2_616_240, "community": 97, "connection": {}, "community_version": "c4f1e2",
            "total_rules": 2_616_337,
            "sync_progress": {"public": {"count": 2_616_240, "state": "syncing", "label": "Downloading"},
                              "community": {"count": 97, "state": "ready", "label": "Community live · 97 corroborated threats"},
                              "catchup": {"status": "idle"}, "activity": {"status": "idle"}}}


@pytest.fixture()
def with_progress(v1, monkeypatch):
    asked = []
    monkeypatch.setattr(load_blackbox("sync.meter"), "graph_progress", lambda *a, **k: asked.append(a) or _progress())
    monkeypatch.setattr(load_blackbox("kernel.node_probe"), "node_sync_probe",
                        lambda cfg, reachable: {"node_reachable": True, "catchup": {}, "subscribed": True})
    v1.asked = asked
    return v1


def test_the_owner_reads_each_tiers_sync_progress_and_the_community_version(with_progress):
    status = _status(with_progress, owner=True).json()
    assert status["sync_progress"] == {"public": {"count": 2_616_240, "state": "syncing", "label": "Downloading"},
                                       "community": {"count": 97, "state": "ready",
                                                     "label": "Community live · 97 corroborated threats"}}
    assert status["community_version"] == "c4f1e2"


def test_no_one_else_reads_the_tiers_progress(with_progress):
    as_agent(with_progress)
    for answer in (with_progress.client.get("/api/v1/threats"), _status(with_progress, owner=False)):
        status = answer.json()
        assert status.get("sync_progress") is None and status.get("community_version") is None
    assert with_progress.asked == []
