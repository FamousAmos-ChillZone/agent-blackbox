"""Blackbox's own assistant is never told to read a log that is closed to agents (DEC-385).

The findings log, the activity log and the file-access and dependency logs are closed to every agent,
Blackbox's own assistant included: an exception keyed on a profile name is a handle an agent can set
(LES-154). The assistant's prompt and the state block in front of each question still told it to read
``findings.jsonl`` and ``audit.jsonl`` from disk, so every answer that followed that advice would hit a
refusal. Its sources are now the state block (mode, rules held, the findings count, the newest
findings, the protected agents), the synced rules for a lookup, and the dashboard's own pages.
"""

from __future__ import annotations

import os
import re

from plugins.blackbox.audit import activity
from plugins.blackbox.chat import command
from plugins.blackbox.dashboard.assistant import state_brief

#: A state file named in the text the assistant is given (``findings.jsonl``, ``ruleset.json``).
_NAMED_FILE = re.compile(r"[A-Za-z0-9_.<>*-]+\.jsonl?\b")


def _closed_log_names(home) -> set[str]:
    """The names of the logs audit writes and an agent may not read, with one file of each kind on disk."""
    for name in ("audit.jsonl", "audit.claude-code.jsonl", "findings.jsonl", "findings.openclaw.jsonl",
                 "file_access.jsonl", "dependencies.jsonl"):
        (home / name).write_text("", encoding="utf-8")
    return {os.path.basename(str(path)) for path in activity._activity_log_paths()}


def _told_to_read() -> set[str]:
    return set(_NAMED_FILE.findall(command._BLACKBOX_SOUL + "\n" + state_brief._HEADER))


def test_the_assistant_is_told_to_read_no_log_closed_to_agents(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    closed = _closed_log_names(tmp_path)
    assert {"findings.jsonl", "audit.jsonl", "file_access.jsonl", "dependencies.jsonl"} <= closed
    named = _told_to_read()
    told = {name for name in named if name in closed or re.fullmatch(r"(audit|findings)\..+\.jsonl", name)}
    assert not told, f"the assistant is told to read closed logs: {sorted(told)}"


def test_the_assistant_is_pointed_at_the_state_block_and_the_dashboard_for_findings_and_activity():
    soul = command._BLACKBOX_SOUL
    assert "state block" in soul and "Findings" in soul and "Activity" in soul
    assert "ruleset.json" in soul   # the synced rules stay its lookup (not a closed log)
