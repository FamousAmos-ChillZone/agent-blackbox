"""The agents screen's Connected agents strip through v1 (engine SDK M2; DEC-298).

The strip reads ``/api/agents`` (``dashboard/agents_routes.agents_payload``) and v1 had none of it
(misc/proposals/engine-sdk-agents-screen-map.md, item 6). Contracts for ``GET /api/v1/agents/connected``:
- the owner reads one card per protected agent (kind, its folder and a label, whether it is active, how many findings
  it has, whether it is local, whether it is the Hermes home Blackbox runs in or the one the dashboard manages) —
  the same builder the dashboard's own route uses, so the two can not drift;
- no card carries the node's wallet address, the community report counts or the community's agents (decided:
  community work is parked, the address was only a tooltip);
- an agent is refused.
Red on d76b571015.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

try:
    import hermes_yaml as yaml  # Hermes 0.21.7+
except ImportError:  # older Hermes
    import yaml

WALLET = "0x" + "ab" * 20


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A fake home: the main Hermes home, protected, and the real v1 app with a node whose wallet is WALLET."""
    home = tmp_path / "home"
    main = home / ".hermes"
    (main / "profiles" / "work").mkdir(parents=True)
    (main / "config.yaml").write_text(yaml.safe_dump({"plugins": {"enabled": []}}), encoding="utf-8")
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    monkeypatch.setenv("HERMES_HOME", str(main))
    monkeypatch.delenv("BLACKBOX_AUTO_ATTACH", raising=False)
    dkg = load_blackbox("kernel.dkg_client")
    monkeypatch.setattr(dkg.DkgClient, "agent_identity", lambda self: {"agentAddress": WALLET})
    monkeypatch.setattr(dkg.DkgClient, "reachable", lambda self, timeout=None: True)
    v1 = build_v1(tmp_path, monkeypatch)
    load_blackbox("attach").attach_hermes(main)
    return v1, main


def test_the_owner_reads_a_card_per_protected_agent_and_never_the_wallet(machine):
    v1, main = machine
    as_plain_program(v1)
    answer = v1.client.get("/api/v1/agents/connected", headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 200, answer.text
    cards = answer.json()["items"]
    card = next(card for card in cards if card["folder"] == str(main))
    assert (card["kind"], card["label"], card["local"]) == ("hermes", main.name, True)
    assert isinstance(card["active"], bool) and isinstance(card["findings"], int)
    for name in ("blackbox_host", "dashboard_managed"):
        assert isinstance(card[name], bool)
    assert WALLET not in answer.text and "address" not in card and "reports" not in card


def test_an_agent_is_refused_the_strip(machine):
    v1, _main = machine
    as_agent(v1)
    assert v1.client.get("/api/v1/agents/connected").status_code == 403
