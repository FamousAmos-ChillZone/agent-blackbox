"""Every agent's timeline and kept prompts are closed to READS as well as writes inside the Linux agent sandbox, from
the ONE kernel list (``kernel.protected_defaults.AGENT_RECORD_PLACES``, LES-137; review, 1.10 whole-branch,
security 10: an agent could read other agents' timelines and the prompt text the person had kept).

The profile hides each place (``hide-dir``) and has the launcher make a missing one first (``placeholder-dir``), so
an agent can neither read one nor create one the dashboard would later fill. Only the dashboard, outside every
sandbox, reads them. The effect on a real kernel is ``test_blackbox_linux_agent_records_live.py``.
"""

from __future__ import annotations

import os

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile


def _lines(tmp_path, monkeypatch) -> tuple[list[str], str]:
    home = str(tmp_path / "home")
    monkeypatch.setenv("BLACKBOX_HOME", f"{home}/.hermes/blackbox")
    monkeypatch.setattr(probe, "probe", lambda *_args: {"placeholders": True})   # a launcher that makes placeholders
    places = build([], [], [], f"{home}/canary", is_folder=lambda _path: True)
    return profile.render(places, home=home, runtime="/run/user/1000").splitlines(), f"{home}/.hermes/blackbox"


def test_the_kernel_list_names_every_agents_timeline_and_kept_prompts():
    assert "agent-hooks/instances" in protected_defaults.AGENT_RECORD_PLACES


def test_every_agent_record_place_is_hidden_and_made_first(tmp_path, monkeypatch):
    lines, blackbox_home = _lines(tmp_path, monkeypatch)
    for place in protected_defaults.AGENT_RECORD_PLACES:
        path = os.path.realpath(f"{blackbox_home}/{place}")
        assert f"hide-dir {path}" in lines, place
        assert f"placeholder-dir {path}" in lines, place
