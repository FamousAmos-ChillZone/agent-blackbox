"""Other vendors' root helpers refused to every agent sandbox (DOM-007 N26, M-S-56; LOOP-007 cycle 13).

The agent attack: an app's privileged helper (a LaunchDaemon in ``/Library/LaunchDaemons``, running as root,
often installed with ``SMJobBless`` under ``/Library/PrivilegedHelperTools``) offers Mach / XPC services to
any process that can look them up. Helpers that check their caller weakly are a long line of local
privilege escalations (an updater's ``install`` service, a meeting app's daemon). From inside the default
profile an agent reaches every one of them: on the founder's Mac, Microsoft AutoUpdate's helper
(``com.microsoft.autoupdate.helper.install``, ``.clone`` …), Office licensing, OneDrive's updaters and Zoom's
daemon (read 2026-12-14).

Every Mach service a NON-Apple LaunchDaemon on this Mac registers is refused by exact name, read from the
plists when the profile is rendered (a vendor installed later is refused at the next render). Apple's own
daemons live in ``/System/Library/LaunchDaemons`` and are not touched here; Blackbox's own helper
(:data:`OWN_LABELS`) is never refused. Agents' normal work does not go through another vendor's root
daemon (the command-line tools that have one, Docker among them, speak over sockets).

Usage::

    vendor_services()        # ('com.microsoft.autoupdate.helper.install', …)
    vendor_daemon_lines()    # the refusal, tagged blackbox:vendor-daemons
"""

from __future__ import annotations

import glob
import os
import plistlib

from ..sbpl import quote, tagged

KIND = "vendor-daemons"
#: Where third-party root helpers are registered (Apple's are under /System/Library/LaunchDaemons).
LAUNCH_DAEMONS = "/Library/LaunchDaemons"
#: Blackbox's own helper: never refused (it speaks over a socket today; kept should it ever register a service).
OWN_LABELS = ("ai.umanitek.",)
#: The most plists read, and the most bytes of one.
MAX_PLISTS = 256
MAX_PLIST_BYTES = 256 * 1024


def vendor_services(folder: str = "") -> tuple[str, ...]:
    """Every Mach service the non-Apple LaunchDaemons in *folder* (default :data:`LAUNCH_DAEMONS`) register,
    sorted, Blackbox's own left out. A plist that can not be read is skipped."""
    folder = folder or LAUNCH_DAEMONS
    found: set[str] = set()
    for path in sorted(glob.glob(os.path.join(folder, "*.plist")))[:MAX_PLISTS]:
        try:
            if os.path.getsize(path) > MAX_PLIST_BYTES:
                continue
            with open(path, "rb") as handle:
                job = plistlib.load(handle)
        except (OSError, ValueError, plistlib.InvalidFileException):
            continue
        label = str(job.get("Label", "")) if isinstance(job, dict) else ""
        services = job.get("MachServices") if isinstance(job, dict) else None
        if label.startswith("com.apple.") or label.startswith(OWN_LABELS) or not isinstance(services, dict):
            continue
        found.update(name for name in services if isinstance(name, str) and name and not name.startswith(OWN_LABELS))
    return tuple(sorted(found))


def vendor_daemon_lines(folder: str = "") -> list[str]:
    """The refusal of every :func:`vendor_services` name ([] when there is none)."""
    names = vendor_services(folder)
    if not names:
        return []
    return tagged(["(deny mach-lookup " + " ".join(f"(global-name {quote(name)})" for name in names) + ")"], KIND)


__all__ = ["KIND", "LAUNCH_DAEMONS", "MAX_PLISTS", "OWN_LABELS", "vendor_daemon_lines", "vendor_services"]
