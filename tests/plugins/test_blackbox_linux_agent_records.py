"""Every agent's timeline and kept prompts reach the Linux agent sandbox's profile as a HIDDEN folder, through the
generic policy's protected places, from the ONE kernel definition (``kernel.protected_defaults.AGENT_TIMELINES``,
LES-137; review, 1.10 whole-branch, security 10). Missing when the policy is built (a first run), it is hidden all the
same and the launcher makes it first: a folder made after the start would get no mount. The effect on a real kernel is
``test_blackbox_linux_agent_records_live.py``.
"""

from __future__ import annotations

import os

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile


def test_the_linux_profile_hides_the_agent_records_folder(tmp_path, monkeypatch):
    home = tmp_path / "home"
    records = home / ".hermes" / "blackbox"
    records.joinpath(*protected_defaults.AGENT_TIMELINES).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(records))
    monkeypatch.setattr(probe, "probe", lambda *_args: {})
    lines = profile.render(sandbox.policy(ShieldMode(enabled=True)), home=str(home), runtime="/run/user/1000").splitlines()
    assert f"hide-dir {os.path.realpath(records.joinpath(*protected_defaults.AGENT_TIMELINES))}" in lines


def test_a_records_folder_missing_when_the_policy_is_built_is_hidden_and_made_first(tmp_path, monkeypatch):
    home = tmp_path / "home"
    records = home / ".hermes" / "blackbox"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(records))
    monkeypatch.setattr(probe, "probe", lambda *_args: {"placeholders": True})
    lines = profile.render(sandbox.policy(ShieldMode(enabled=True)), home=str(home), runtime="/run/user/1000").splitlines()
    path = os.path.realpath(records.joinpath(*protected_defaults.AGENT_TIMELINES))
    assert f"hide-dir {path}" in lines and f"placeholder-dir {path}" in lines
