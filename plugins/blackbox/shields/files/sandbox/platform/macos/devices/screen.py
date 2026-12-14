"""The opt-in per-agent switch "may not use the screen": the window server refused (LOOP-007; DOM-007 N1.16 /
N5.4; Mira's live round M1, private record 2026-12-14-macos-a-sandboxed-agent-can-still-post-m).

The agent attack: a sandboxed agent posts keyboard and mouse events (CGEventPost) into the person's other
apps, its Terminal included, which runs them unsandboxed. Posting goes to the WINDOW SERVER, which judges the
poster itself: the HID refusals (:mod:`.hid`) do not reach it. Measured on Mira's VM (macOS 26.6.2, 3 runs per
case): the default profile let a posted mouse move through 6 of 6; refusing tccd did not stop it; refusing
the window server did, 6 of 6. Seatbelt can not split posting from the rest of the window server.

What it breaks: nothing the agent starts can open a window or an app (a test browser, a plot window, an editor
it launches). Command-line work keeps working (python, git, pbcopy, defaults and say were measured). So it is
OFF by default (the founder's rule: a protection that blocks normal work is opt-in), switched on per agent
with the ``screen`` permission set to block. The opt-in disclaim (``terminal-permissions`` refused) closes
posting too where the terminal held Accessibility, and keeps windows working.

Usage::

    screen_lines()   # rendered while the agent's "screen" permission is blocked
"""

from __future__ import annotations

from ..sbpl import quote, tagged

KIND = "screen"
#: The window server's Mach services, by family: the connection every window, event and screen read goes through.
WINDOW_SERVER_PREFIXES = ("com.apple.windowserver.",)


def screen_lines() -> list[str]:
    """The window server refused, tagged ``blackbox:screen``."""
    names = " ".join(f"(global-name-prefix {quote(prefix)})" for prefix in WINDOW_SERVER_PREFIXES)
    return tagged([f"(deny mach-lookup {names})"], KIND)


__all__ = ["KIND", "WINDOW_SERVER_PREFIXES", "screen_lines"]
