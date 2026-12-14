"""A repository's ``.git/config`` watched for new keys that run code later (DEC-218).

WHY: inside the agent sandbox the repository's own ``.git/config`` stays writable (agents add remotes and branch
tracking), and the hooks refuse only the ``git config`` COMMAND that writes a run-later key (DEC-167). A script —
``python3 build.py`` writing ``core.fsmonitor`` — passes both, and git runs that command as the person at their
next ``git status``, outside every sandbox. So the EFFECT is checked: the repository's code-running entries (the
ONE key list, ``kernel.persistence_places.git_settings.run_later_entries``) are taken before a call when not
known, and compared after it and at a session's end. A new or changed one is a HIGH finding and is taken back —
the key unset and the values it had put back — with git itself on the file alone (no system or global settings
read, nothing run). The person's ``startup-items`` permission keeps it, flagged. Removals and every other key
stay: an agent's ordinary git work is untouched.

What this can not see (stated): a key written and USED within one call (the call runs git itself); a repository
first met after the change (its first look is the snapshot); a repository outside the call's folder and its
parents. The root helper's watch mirrors this for runs outside the hooks (the platform engineers').

Pattern: **Memento** — the snapshot of a repository's code-running entries, restored on a change.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Optional

from ...detection import Finding
from ...kernel import constants, persistence_places, threat_ids
from ...kernel.bounded_files import atomic_write, read_json_object, read_small_text
from ...kernel.persistence_places import git_settings

logger = logging.getLogger(__name__)

#: The finding's name (``Finding.matched``).
WATCH = "git-config-run-later"
#: Where the snapshots live, in Blackbox's home (a self-protection place).
STATE_FILE = "git-config-watch.json"
#: Bounds: folders climbed to find a repository, bytes of one settings file, repositories remembered.
MAX_CLIMB, MAX_CONFIG_BYTES, MAX_REPOSITORIES = 40, 256 * 1024, 500
#: How long the revert's git may take.
GIT_SECONDS = 5
#: The repositories this process already has a snapshot of: the hot path skips the state file for them (WHY: a
#: read of it per call cost ~0.1 ms; the dashboard is one long-lived process).
_known: set[str] = set()


def repository_settings(folder: str) -> Optional[Path]:
    """The ``.git/config`` of the repository *folder* is in (a worktree's or submodule's ``gitdir:`` followed)."""
    current = Path(folder or ".").expanduser()
    for _ in range(MAX_CLIMB):
        dot_git = current / ".git"
        if dot_git.is_dir():
            settings = dot_git / "config"
            return settings if settings.is_file() else None
        if dot_git.is_file():
            pointer = (read_small_text(str(dot_git), 4096) or "").strip()
            if pointer.startswith("gitdir:"):
                git_dir = Path(pointer.removeprefix("gitdir:").strip())
                settings = (git_dir if git_dir.is_absolute() else current / git_dir) / "config"
                return settings if settings.is_file() else None
            return None
        if current.parent == current:
            return None
        current = current.parent
    return None


def _entries(settings: Path) -> Optional[frozenset[tuple[str, str]]]:
    text = read_small_text(str(settings), MAX_CONFIG_BYTES)
    return None if text is None else git_settings.run_later_entries(text)


def _state() -> dict[str, list[list[str]]]:
    return read_json_object(constants.blackbox_home() / STATE_FILE) or {}


def _remember(key: str, entries: frozenset[tuple[str, str]]) -> None:
    state = _state()
    state.pop(key, None)
    state[key] = sorted([list(entry) for entry in entries])
    _known.add(key)
    while len(state) > MAX_REPOSITORIES:
        state.pop(next(iter(state)))
    atomic_write(constants.blackbox_home() / STATE_FILE, json.dumps(state, indent=1) + "\n")


def before(folder: str) -> None:
    """At a call's judgement: the snapshot of *folder*'s repository, when Blackbox has none yet. Never raises."""
    try:
        settings = repository_settings(folder)
        if settings is None:
            return
        key = os.path.realpath(settings)
        if key in _known:
            return
        if key in _state():
            _known.add(key)
        elif (entries := _entries(settings)) is not None:
            _remember(key, entries)
    except (OSError, ValueError) as error:
        logger.debug("blackbox: the .git/config snapshot could not be taken: %s", error)


def after(folder: str, permissions: Any, tool_name: str = "") -> list[Finding]:
    """After a call (and at a session's end): a finding per code-running entry *folder*'s repository gained since
    its snapshot — taken back and HIGH, or kept and flagged when *permissions* allow ``startup-item``. Never raises."""
    try:
        settings = repository_settings(folder)
        current = _entries(settings) if settings is not None else None
        if settings is None or current is None:
            return []
        key = os.path.realpath(settings)
        known_list = _state().get(key)
        known = frozenset(tuple(entry) for entry in known_list) if isinstance(known_list, list) else None
        if known is None or current == known:
            if known is None:
                _remember(key, current)   # first met after the call: its first look is the snapshot (stated)
            return []
        added = current - known
        allowed = bool(added) and bool(permissions is not None and permissions.allowing(persistence_places.STARTUP_ITEM))
        taken_back = not allowed and _take_back(settings, added, known)
        # Kept (allowed, or git could not take it back: said once, HIGH) — else the file as it is after the take-back.
        _remember(key, (_entries(settings) or known) if taken_back else current)
        return [_finding(tool_name, entry, allowed, taken_back) for entry in sorted(added)]
    except (OSError, ValueError) as error:
        logger.warning("blackbox: the .git/config watch could not look: %s", error)
        return []


def _take_back(settings: Path, added: frozenset[tuple[str, str]], known: frozenset[tuple[str, str]]) -> bool:
    """Unset every key *added* touches and put back the values *known* had for it, with git on the file alone."""
    git = shutil.which("git")
    if git is None:
        return False
    with tempfile.TemporaryDirectory(prefix="blackbox-git-") as empty_home:
        env = {"PATH": os.environ.get("PATH", ""), "HOME": empty_home, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_CONFIG_GLOBAL": os.devnull, "LC_ALL": "C"}
        for key in sorted({entry_key for entry_key, _value in added}):
            steps = [["--unset-all", key]] + [["--add", key, value] for known_key, value in sorted(known) if known_key == key]
            for step in steps:
                done = subprocess.run([git, "config", "--file", str(settings), *step], env=env, capture_output=True,
                                      timeout=GIT_SECONDS, check=False)
                if done.returncode not in (0, 5):   # 5: nothing to unset
                    return False
    return True


def _finding(tool_name: str, entry: tuple[str, str], allowed: bool, taken_back: bool) -> Finding:
    key, value = entry
    outcome = "kept: the person allowed startup items" if allowed else "taken back" if taken_back else "could not be taken back"
    return Finding(
        identifier=threat_ids.fileaccess_identifier(tool_name or "effect", WATCH), category="fileaccess",
        severity="medium" if allowed else "high",
        title=f"A repository's git settings gained {key}, which runs code at the person's next git ({outcome})",
        tool_name=tool_name or "effect", matched=WATCH, evidence=f"{key} in .git/config — {outcome}", confirmed=False,
        source="custom", fields={"key": key, "outcome": outcome, "value_length": len(value)})


def report_after(config: Any, folder: str, tool_name: str, session_id: str, tool_call_id: str = "") -> None:
    """Hermes' post hook and session end: :func:`after` with this process's permissions, reported and audited.
    *config* loads the settings inside the fail-open boundary. Never raises."""
    from .. import reporting   # the guard's reporter (it imports this package's siblings)
    from ... import shields
    try:
        findings = after(folder, shields.hook_permissions("", folder), tool_name)
        if findings:
            reporting._report_and_audit(config(), "git_config_effect", findings, {
                "tool_name": tool_name, "session_id": session_id, "tool_call_id": tool_call_id, "decision": "flag"})
    except Exception as exc:  # health: allow BLE001 -- the post hook's fail-open boundary; hook_failed records it (FIX-0160)
        reporting.hook_failed("post_tool_call", exc, tool_name=tool_name, consequence="the repository's git settings were not checked")


__all__ = ["WATCH", "after", "before", "report_after", "repository_settings"]
