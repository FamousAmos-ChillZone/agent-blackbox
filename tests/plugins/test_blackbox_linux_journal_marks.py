"""The Linux reader of Blackbox's refusal marks in the person's systemd journal.

Security finding (OS attack-surface map DOM-006 N12.12, Linux): the marks are selected by their
identifier (``blackbox-hook``), which any process of the person can write with ``logger -t`` or
``systemd-cat``, and one look reads at most a window of them. The runner writes its marks over
journald's native protocol only, so the reader asks for that transport and nothing else: cheap
forged lines never fill the window. The window itself is one contract the spool reads (a full read
is could-not-tell); a drift test holds the two numbers equal.
"""

from __future__ import annotations

import subprocess

from plugins.blackbox.agent_hooks.observe import platform as observe_platform
from plugins.blackbox.agent_hooks.observe.platform import linux as linux_platform


def test_only_marks_written_over_the_native_protocol_are_read(monkeypatch, tmp_path):
    asked: list[list[str]] = []

    def run(args, **_kwargs):
        asked.append(list(args))
        return subprocess.CompletedProcess(args, 0, stdout='{"BLACKBOX_SPOOL_ID": "1-2-0123abcd", "_PID": "7"}\n', stderr="")

    monkeypatch.setattr(linux_platform.subprocess, "run", run)
    (tmp_path / "cursor").write_text("s=1", encoding="utf-8")   # past the first look, which only sets the place
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert marks == [{"BLACKBOX_SPOOL_ID": "1-2-0123abcd", "_PID": "7"}]
    assert "_TRANSPORT=journal" in asked[0], f"logger and systemd-cat lines would fill the window: {asked[0]}"
    assert "--identifier=blackbox-hook" in asked[0]


def test_the_linux_window_is_the_one_the_spool_reads():
    assert linux_platform.MAX_JOURNAL_MARKS == observe_platform.JOURNAL_WINDOW


def test_with_no_cursor_the_place_is_set_at_the_journal_end_so_the_first_mark_is_not_lost(monkeypatch, tmp_path):
    """Review of N12.12: journalctl writes its cursor only after showing a matching entry, so with no
    Blackbox mark yet every look was a "first" one and the first real refusal mark was read and
    dropped. A missing cursor is now placed at the end of the person's whole journal, unfiltered."""
    asked: list[list[str]] = []

    def run(args, **_kwargs):
        asked.append(list(args))
        return subprocess.CompletedProcess(args, 0, stdout='{"__CURSOR": "s=abc;i=1", "MESSAGE": "any line"}\n', stderr="")

    monkeypatch.setattr(linux_platform.subprocess, "run", run)
    cursor = tmp_path / "cursor"
    assert linux_platform.journal_marks("blackbox-hook", str(cursor)) == []
    assert cursor.read_text(encoding="utf-8") == "s=abc;i=1", "no place set: the next look's first mark is dropped again"
    assert not any(arg.startswith("--identifier") for arg in asked[0]), "the place must be the whole journal's end"
