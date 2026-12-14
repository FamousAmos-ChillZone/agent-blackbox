"""Blackbox's own refusal marks in the person's system journal, read with ``journalctl``
(:func:`journal_marks`; DOM-006 N12.12). Moved from the Linux observer's package entry (no behaviour
change); the entry re-exports every name here.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

from .....kernel.bounded_files import atomic_write
from ..journal_look import cut_short


def _place_cursor_at_end(cursor_file: str) -> list[dict[str, str]] | None:
    """Writes the cursor of the newest entry in the person's journal (of any kind) to *cursor_file*:
    [] once placed (or when the journal is empty), None when the journal can not be read."""
    try:
        done = subprocess.run(["journalctl", "--user", "--quiet", "--no-pager", "--output=json", "--lines=1"],
                              capture_output=True, text=True, timeout=JOURNAL_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    for line in done.stdout.splitlines()[-1:]:
        try:
            cursor = json.loads(line).get("__CURSOR")
        except (ValueError, AttributeError):
            return None
        if isinstance(cursor, str) and cursor:
            atomic_write(Path(cursor_file), cursor, mode=0o600)
    return []


#: One ``journalctl`` page of marks, the most pages one look reads, and how long the whole look may
#: take. WHY pages (DOM-006 N12.12, the manager's order): a single 500-mark read let a flood of 500
#: forged marks at every look keep a real one out of reach for good; a look now reads on from the
#: cursor until a short page, and only a look that reaches the last page is could-not-tell.
MAX_JOURNAL_MARKS, MAX_JOURNAL_PAGES, JOURNAL_SECONDS = 500, 20, 10.0
_JOURNAL_FIELD = re.compile(r"^(?:BLACKBOX_[A-Z_]{1,40}|_PID|_SYSTEMD_USER_UNIT|_SYSTEMD_CGROUP|__REALTIME_TIMESTAMP)$")


def journal_marks(tag: str, cursor_file: str) -> list[dict[str, str]] | None:
    """The person's journal entries tagged *tag* written since the last call that used *cursor_file*
    (``journalctl --cursor-file`` keeps the place), oldest first, each as its ``BLACKBOX_*`` fields
    and the journal's own trusted ones (``_PID``, the unit, the time); None when the journal can
    not be read here. It reads page after page of :data:`MAX_JOURNAL_MARKS` from the cursor until a
    page comes back short, at most :data:`MAX_JOURNAL_PAGES` pages in :data:`JOURNAL_SECONDS` in all:
    a call that returns the whole window may have left more after them (could-not-tell, DOM-006
    N12.12); the next call goes on from the cursor. A page that fails or times out after the first
    ends the look with the pages already read (the cursor has moved past only those), marked
    :func:`..journal_look.cut_short` so the caller reports it could-not-tell too; so does a FIRST page
    that fails (review): None is only "no journalctl on this machine".

    Only marks written over journald's native protocol (``_TRANSPORT=journal``) are asked for: the
    runner writes nothing else, so ``logger -t blackbox-hook`` and ``systemd-cat`` lines (any process
    of the person can send them) are never read and never fill the window. WHY no stricter filter:
    no trusted field proves the runner wrote a mark — ``_CMDLINE`` is the writer's own argv and
    ``_EXE`` is the shared Python — so dropping marks on them could lose a real refusal (LES-154);
    a flood can only push a real mark to a later call, never past the cursor.

    With no cursor yet, the place is set at the end of the person's whole journal and nothing is
    returned (review: journalctl writes its cursor only after showing a matching entry, so with no
    mark yet every look was a "first" one and the first real refusal mark was read and dropped)."""
    if not os.path.exists(cursor_file):
        return _place_cursor_at_end(cursor_file)
    deadline = time.monotonic() + JOURNAL_SECONDS
    marks: list[dict[str, str]] = []
    for page in range(MAX_JOURNAL_PAGES):
        try:
            shown = _journal_page(tag, cursor_file, deadline - time.monotonic())
        except FileNotFoundError:
            return None   # no journalctl on this machine: no journal here
        if shown is None:   # the journal is there and a page failed: the look ended early, could-not-tell
            return cut_short(marks)
        marks.extend(shown)
        if len(shown) < MAX_JOURNAL_MARKS:
            break
    return marks


def _journal_page(tag: str, cursor_file: str, seconds: float) -> list[dict[str, str]] | None:
    """The next page of marks after *cursor_file*'s place (which journalctl moves past them); None
    when it can not be read in *seconds*."""
    if seconds <= 0:
        return None
    try:
        done = subprocess.run(["journalctl", "--user", "--quiet", "--no-pager", "--output=json", f"--identifier={tag}", "_TRANSPORT=journal",
                               f"--cursor-file={cursor_file}", f"--lines={MAX_JOURNAL_MARKS}"],
                              capture_output=True, text=True, timeout=seconds, check=False)
    except FileNotFoundError:
        raise   # no journalctl: the caller says "no journal", never "could not read it"
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    marks = []
    for line in done.stdout.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            marks.append({key: str(value)[:600] for key, value in entry.items() if _JOURNAL_FIELD.match(key) and isinstance(value, str)})
    return marks
