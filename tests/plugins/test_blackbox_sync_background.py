"""The local graph's rule counts say how many community rules it holds, never a constant 0.

``sync.background.ruleset_sync_counts`` gave ``"community": 0`` whatever the ruleset held (moved as is from the
dashboard, where it fed only a log line), and ``sync.threat_status`` handed it on as ``community_rules``: v1's
``threats.status`` and both clients read 0 on every real engine. Contracts, through the real engine path (the v1
route, ``sync.threat_status``, a compiled ``Ruleset``):
- ``community_rules`` is the community tier's size, the number the community page (``community_threats``) and the
  sync meter's community tier show; ``verified_rules`` is unchanged by it;
- the sync's own result (``sync.run_once``'s counts, the dashboard's sync log) carries the same number.
Red on f42c982d98.
"""

from __future__ import annotations

import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1


def _ruleset():
    """A compiled ruleset: two verified IOCs, and three community reports (one also materialised as an IOC)."""
    compiler = load_blackbox("ruleset.compiler")
    now = time.time()
    community = {f"ioc:domain:c{n}.example": {"identifier": f"ioc:domain:c{n}.example", "reporterCount": 1,
                                              "firstSeen": now - 60, "lastSeen": now - 30} for n in range(3)}
    ioc = {f"ioc:domain:v{n}.example": {"identifier": f"ioc:domain:v{n}.example", "source": "public"} for n in range(2)}
    ioc["ioc:domain:c0.example"] = {"identifier": "ioc:domain:c0.example", "source": "community"}
    return compiler.Ruleset(ioc=ioc, community=community, synced_at=now - 120)


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    built = build_v1(tmp_path, monkeypatch)
    rs = _ruleset()
    monkeypatch.setattr(load_blackbox("ruleset"), "peek", lambda cfg=None: rs)
    return built, rs


def test_the_threat_status_counts_the_community_rules_the_graph_holds(v1):
    built, rs = v1
    as_plain_program(built)
    answer = built.client.get("/api/v1/threats").json()
    assert answer["verified_rules"] == 2
    assert answer["community_rules"] == len(rs.community) == 3, "threats.status says 0 community rules"
    meter = load_blackbox("sync").meter.graph_progress(built.app.state.wiring.config(), rs, rs.counts(), {"node_reachable": True},
                                                       still_arriving=lambda: False)
    assert meter["community"] == answer["community_rules"], "two numbers for one tier"


def test_the_sync_result_carries_the_same_community_count(v1):
    _built, rs = v1
    counts = load_blackbox("sync").ruleset_sync_counts(rs)
    assert counts["community"] == 3 and counts["public"] == 2
