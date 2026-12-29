"""Installing the same version again leaves the DKG node running (BB-493).

The installer restarts the node when the node's settings file changed since the node started. The sync writes its own
profile into that file in the same install, so the two must agree, or every install restarts the node for nothing. Both
REAL writers run here in the order of an install, on a temporary node folder: the installer's, cut out of
``blackbox-install.sh``, and the sync's. No node is started.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.kernel import config, constants
from plugins.blackbox.sync import node_profile, process_limits

INSTALLER = Path(__file__).resolve().parents[1] / "scripts" / "blackbox-install.sh"
GRAPH = constants.DEFAULT_CONTEXT_GRAPH_ID


@pytest.fixture
def installer_writes(tmp_path):
    """``installer_writes(graph)``: one run of the installer's writer; "changed" is what makes it restart the node."""
    text = INSTALLER.read_text(encoding="utf-8")
    start = text.index("<<'PYEOF'\n", text.index("\nensure_blackbox_dkg_config() {")) + len("<<'PYEOF'\n")
    script = tmp_path / "writer.py"
    script.write_text(text[start:text.index("\nPYEOF\n", start)], encoding="utf-8")
    slots = [str(count) for count in process_limits.sync_slots()]

    def run(graph: str = GRAPH) -> str:
        done = subprocess.run([sys.executable, "-I", str(script), str(tmp_path / "dkg"), "9320", "oxigraph-server", "-", "true",
                               graph, GRAPH, "10080", *slots], capture_output=True, text=True, timeout=60, check=False)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout.split()[-1]
    return run


#: Each way the sync can run: by snapshot (the default install), from the node's own recovery, and for another graph.
MODES = {"snapshot": {"snapshot_sync_error": "set aside: still snapshot mode"}, "native": {}, "another graph": {"context_graph_id": "sample/graph"}}


@pytest.mark.parametrize("mode", MODES)
def test_the_same_install_again_finds_the_nodes_settings_unchanged(installer_writes, tmp_path, mode):
    cfg = config.BlackboxConfig(dkg_home=str(tmp_path / "dkg"), **MODES[mode])
    graph = MODES[mode].get("context_graph_id", GRAPH)
    assert installer_writes(graph) == "changed", "a new node"
    node_profile._set_persisted_dkg_sync_state(cfg)
    held = (tmp_path / "dkg" / "config.json").read_bytes()
    for _install in range(2):
        assert installer_writes(graph) == "unchanged"
        assert node_profile._set_persisted_dkg_sync_state(cfg) is False
    assert (tmp_path / "dkg" / "config.json").read_bytes() == held


def test_a_real_change_still_restarts_the_node(installer_writes, tmp_path):
    installer_writes()
    settings = tmp_path / "dkg" / "config.json"
    settings.write_text(json.dumps({**json.loads(settings.read_text(encoding="utf-8")), "durableSyncEnabled": False}), encoding="utf-8")
    assert installer_writes() == "changed"
    assert json.loads(settings.read_text(encoding="utf-8"))["durableSyncEnabled"] is True


def test_a_new_node_starts_with_both_on(installer_writes, tmp_path):
    installer_writes()
    settings = json.loads((tmp_path / "dkg" / "config.json").read_text(encoding="utf-8"))
    assert settings["syncOnConnectEnabled"] is True and settings["vmRecoveryPrefetchEnabled"] is True
