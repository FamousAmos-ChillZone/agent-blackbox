"""The hook runner's folder as on any day but an upgrade's, for tests that need a BROKEN Blackbox to let the agent work.

While an upgrade is under way what can not be judged is refused (``kernel.upgrade_window``), and every file a test has just
written is "just changed": a file's change time can not be set back. So the folder's own copy of the module is told that
nothing counts as recent. Call it after the last ``install_runner``, which writes that copy anew.
"""

from __future__ import annotations

from pathlib import Path


def long_installed(runner_folder: Path) -> None:
    window = Path(runner_folder) / "upgrade_window.py"
    text = window.read_text(encoding="utf-8")
    for name, value in (("RECENT_SECONDS", "60.0"), ("STILL_SECONDS", "2.0")):
        assert f"{name} = {value}" in text, f"kernel/upgrade_window no longer says {name} = {value}"
        text = text.replace(f"{name} = {value}", f"{name} = 0.0")
    window.write_text(text, encoding="utf-8")
