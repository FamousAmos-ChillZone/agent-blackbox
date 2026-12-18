"""Every check one call goes through before it runs, in one list (read by ``guard.hooks._judge``).

Usage::

    raw_findings(cfg, rules, "terminal", {"command": "npm install x"}, shields.snapshot(), notes)
"""

from __future__ import annotations

import functools
import logging
from typing import Any, Optional

from ... import detection, killlist, shields, watch
from ...kernel import action_context, scan_windows
from ...kernel.config import BlackboxConfig
from .. import dependency_files

logger = logging.getLogger(__name__)


def _kill_list_findings(rs: Any, tool_name: str, args: Any) -> list[detection.Finding]:
    """R14: the kill-list finding for this call, if any (fail-open: a bad cached list kills nothing)."""
    try:
        found = killlist.finding_for(killlist.KillList.from_cache(getattr(rs, "kill_list", None)), tool_name, args)
    except Exception as exc:  # pragma: no cover - fail open
        logger.debug("blackbox: kill-list check skipped: %s", exc)
        return []
    return [found] if found is not None else []


def raw_findings(cfg: BlackboxConfig, rs: Any, tool_name: str, args: Any,
                 active: shields.ShieldsSnapshot, notes: Optional[list[str]] = None) -> list[detection.Finding]:
    """All raw findings for one call, gathered here so new detectors join without growing the hook body.
    What could not be checked is added to *notes* (None: not kept)."""
    notes = [] if notes is None else notes
    isolated = detection.run_isolated   # each check on its own: one that raises costs only its findings
    core = functools.partial(detection.run_call_check, tool_name=tool_name, args=args, every_mode=True)   # … and refuses the call
    raw = detection.detect_all(tool_name, args, rs, discover=cfg.discover)
    notes += scan_windows.unread_note(detection.injection_scan_text(args))   # a text too long to read in full says so
    raw += core("detect_custom_fileaccess", lambda tool, call: detection.detect_custom_fileaccess(tool, call, cfg.protected_paths))
    raw += shields.check(tool_name, args, active)
    # KI-473: an agent never switches its guard off.
    raw += core("detect_guard_tamper", lambda tool, call: detection.detect_guard_tamper(tool, call, cfg))
    # Nor switches any agent's hooks off, its own or another's, user-level or in a project (R8, High).
    raw += core("detect_hook_switch_off", detection.detect_hook_switch_off)
    # Nothing an agent leaves may start by itself later, outside its checks (the sandbox's own list).
    raw += core("detect_persistence_write", detection.detect_persistence_write)
    # An agent's sudo write to the machine's own folders: refused in Block mode (the Linux sudo policy).
    raw += detection.run_call_check("detect_privileged_write", detection.detect_privileged_write, tool_name, args)
    # An agent asking for root is made visible (a flag, never a refusal: D7 leaves sudo alone).
    raw += isolated("detect_elevation", lambda: detection.detect_elevation(tool_name, args))
    # R14: curator-signed DISABLE / WARN, last-good list.
    raw += isolated("kill_list", lambda: _kill_list_findings(rs, tool_name, args))
    raw += isolated("watch", lambda: watch.check(tool_name, args, agent=action_context.acting_agent()))   # flag first, then block
    # KI-595: the manifests and lockfiles an install installs from, and packages a write adds to them.
    raw += isolated("dependency_files", lambda: dependency_files.before_call(cfg, rs, tool_name, args, notes))
    return raw


__all__ = ["raw_findings"]
