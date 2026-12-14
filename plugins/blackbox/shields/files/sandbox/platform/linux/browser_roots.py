"""Browser profile roots that appear while their browser is not installed, reported (Linux).

The sandbox closes every EXISTING profile root to writes (``kernel.protected_defaults.
BROWSER_PROFILE_PLACES``, the never-list's ``ro`` lines), but a root missing when an agent starts can
not be bound, and a placeholder would create ``~/.mozilla`` or ``~/.config/google-chrome`` on a machine
without the browser. So each sandbox sync looks instead (:func:`check`, called by ``prepare``): a root
that appears after the first look while no matching browser is installed was prepared BEFORE the
browser existed — an agent planting a profile (with its extension) for the person's first run, which
the dashboard's pairing would then trust. One HIGH finding per root. The browser's own first run, with
the browser installed, makes its root without a finding. The first look only records what is there.

Usage::

    browser_roots.check(home, state)   # at each sync; findings through the audit log
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from ......kernel import protected_defaults
from ......kernel.bounded_files import atomic_write, read_small_text

#: The finding a root made without its browser raises.
FINDING_ID = "agent:browser-profile-prepared"
#: Where the roots already seen are kept (in the sandbox's state folder).
SEEN_FILE = "browser-roots-seen.json"
#: Which programs make each root (a root's folder name after the home → the browser's program names).
_PROGRAMS = (
    ("/.mozilla/", ("firefox", "firefox-esr")), ("/snap/firefox/", ("firefox",)), ("org.mozilla.firefox", ("firefox",)),
    ("google-chrome", ("google-chrome", "google-chrome-stable", "google-chrome-beta", "google-chrome-unstable")),
    ("com.google.Chrome", ("google-chrome",)), ("chromium", ("chromium", "chromium-browser")),
    ("Brave-Browser", ("brave-browser", "brave")), ("microsoft-edge", ("microsoft-edge", "microsoft-edge-stable")),
    ("com.microsoft.Edge", ("microsoft-edge",)), ("vivaldi", ("vivaldi", "vivaldi-stable")), ("opera", ("opera",)),
)
#: Where Flatpak and snap put their launchers (``which`` does not always see them from a service).
_APP_BINS = ("/var/lib/flatpak/exports/bin", "/snap/bin")


def _programs(root: str) -> tuple[str, ...]:
    for marker, programs in _PROGRAMS:
        if marker in root:
            return programs
    return ()


def _installed(programs: tuple[str, ...]) -> bool:
    """Whether any of *programs* is installed (on PATH, or a snap or Flatpak launcher)."""
    folders = (*os.environ.get("PATH", "").split(os.pathsep), *_APP_BINS)
    return any(shutil.which(program, path=os.pathsep.join(folders)) for program in programs)


def _roots(home: str) -> list[str]:
    return [home.rstrip("/") + root[1:] for root in protected_defaults.BROWSER_PROFILE_ROOTS
            if root.startswith("~/") and not root.startswith("~/Library/")]


def check(home: str, state: Path) -> list[str]:
    """Records the roots there now; reports each one new since the last look whose browser is not
    installed (the first look reports nothing). Answers the roots reported."""
    seen_file = state / SEEN_FILE
    first = not seen_file.exists()
    try:
        seen = set(json.loads(read_small_text(str(seen_file), 64 * 1024) or "[]"))
    except ValueError:
        seen = set()
    present = [root for root in _roots(home) if os.path.isdir(root)]
    new = [root for root in present if root not in seen]
    reported = [] if first else [root for root in new if not _installed(_programs(root))]
    if reported:
        _report(home, reported)
    if new or first:
        state.mkdir(parents=True, exist_ok=True)
        atomic_write(seen_file, json.dumps(sorted(seen | set(present))), mode=0o600)
    return reported


def _report(home: str, roots: list[str]) -> None:
    from ...... import audit   # late: only a new root asks
    shown = ", ".join(root.replace(home.rstrip("/"), "~", 1) for root in roots)
    audit.record_for("agent-sandbox", event="browser_profile_prepared", findings=[{
        "identifier": FINDING_ID, "category": "escalation", "severity": "high", "source": "custom", "kind": "flag-only",
        "title": "A browser profile folder appeared before that browser was installed",
        "matched": "browser-profile-prepared", "confirmed": False, "evidence": shown[:300],
        "advice": ("A browser keeps its sign-ins and extensions in this folder, and the browser is not installed here. "
                   "Something prepared it before the browser's first run: an agent could plant an extension that way. "
                   "Look at what is in it, and remove it if you did not make it.")}],
        detail={"decision": "flag", "roots": len(roots)})


__all__ = ["FINDING_ID", "SEEN_FILE", "check"]
