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
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert marks == [{"BLACKBOX_SPOOL_ID": "1-2-0123abcd", "_PID": "7"}]
    assert "_TRANSPORT=journal" in asked[0], f"logger and systemd-cat lines would fill the window: {asked[0]}"
    assert "--identifier=blackbox-hook" in asked[0]


def test_the_linux_window_is_the_one_the_spool_reads():
    assert linux_platform.MAX_JOURNAL_MARKS == observe_platform.JOURNAL_WINDOW
