"""A journal place that was set and is gone is could-not-tell, never a quiet first look (LOOP-012 G1.2).

DOM-006 N12.12. The spool reads Blackbox's refusal marks from the system journal after a cursor it
keeps. The first look only sets that place (older marks are history). But a cursor DELETED after the
first look read as a first look again: the place jumped to the journal's end and every mark written
in between, a refused action whose spooled note was removed among them, was skipped unreported. The
spool now remembers that it set a place, and a missing cursor after that is reported (HIGH,
could-not-tell) before the place is set again. In-process; the journal is faked at the OS seam.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.blackbox import audit
from plugins.blackbox.agent_hooks.observe import platform as observe_platform
from plugins.blackbox.agent_hooks.protect import spool


@pytest.fixture
def machine(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    (tmp_path / "bb").mkdir()

    def journal(tag, cursor):   # the reader sets the place when there is none, as the Linux one does
        if not Path(cursor).exists():
            Path(cursor).write_text("s=end", encoding="utf-8")
        return []

    monkeypatch.setattr(observe_platform, "journal_marks", journal)
    return tmp_path


def _not_read() -> list[dict]:
    return [finding for finding in audit.read_findings(limit=50) if finding.get("identifier") == spool.NOT_READ_ID]


def test_the_first_look_sets_the_place_and_reports_nothing(machine):
    spool.replay()
    assert spool._cursor_path().exists() and not _not_read()
    spool.replay()
    assert not _not_read(), "a later look with the place there reports nothing"


def test_a_place_removed_after_the_first_look_is_reported(machine):
    spool.replay()
    spool._cursor_path().unlink()
    spool.replay()
    assert _not_read(), "the marks between the removed place and the journal's end were skipped unreported"
    assert spool._cursor_path().exists(), "the place is set again"
