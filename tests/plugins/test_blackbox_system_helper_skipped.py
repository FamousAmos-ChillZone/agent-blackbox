"""A Blackbox installed without its system protection helper on purpose (a test's BLACKBOX_SYSTEM_PROTECTION=no) says so
on Network Shield's card, never only "not installed" (the installer leaves ``system-protection-skipped`` in Blackbox's home)."""

from __future__ import annotations

from plugins.blackbox.kernel import system_helper
from plugins.blackbox.shields.network import status


def test_the_card_says_the_helper_was_skipped_on_purpose(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    monkeypatch.setattr(status.helper, "installed", lambda: False)
    assert status._helper_section({}).rows[0].text == "System protection helper not installed"
    (tmp_path / system_helper.SKIPPED_MARK).touch()
    row = status._helper_section({}).rows[0]
    assert row.text == "System protection helper not installed (skipped on purpose)" and "on purpose" in row.sub
