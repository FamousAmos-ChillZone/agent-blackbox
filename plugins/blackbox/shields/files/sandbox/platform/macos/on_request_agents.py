"""Per-user launch agents that start work on request: refused to every sandboxed agent (DOM-007 N2.12;
LOOP-PENDING-c12654 cycle 1; Ivan's red test 0ebd79e407).

The agent attack: a launch agent of the person's session runs OUTSIDE any Seatbelt profile, and launchd
starts it on the first lookup of one of its Mach services. When that service installs, launches or
pipes to a program for its caller, a sandboxed agent that looks it up has code run outside its
sandbox, the same class as the AppleEvents and launchd rows. Xcode's previews daemon is the measured
case: ``installservice`` installs and launches a preview build, the pipe services talk to what it runs.

:data:`ON_REQUEST_AGENTS` is the ONE list (LES-137): each launch agent by its plist label, the prefix
of its Mach services and why. Every service it registers is refused by prefix, so a service added
in a later macOS is covered too; the drift test proves each prefix covers every Mach service the
plist on this Mac declares. None of them serves command-line work: Xcode's SwiftUI previews and
Folder Actions belong to the person's apps, not an agent's shell.

Usage::

    on_request_lines()   # the profile's refusals, rendered with the never-list
"""

from __future__ import annotations

from typing import NamedTuple

from .sbpl import quote, tagged

KIND = "launch-agents"
#: Where macOS keeps the per-user launch agents' plists (read by the drift test).
LAUNCH_AGENTS = "/System/Library/LaunchAgents"


class OnRequestAgent(NamedTuple):
    """One launch agent: its plist label, the prefix every one of its Mach services starts with, and why."""

    label: str
    prefix: str
    why: str


ON_REQUEST_AGENTS = (
    OnRequestAgent("com.apple.dt.previewsd", "com.apple.dt.previewsd.",
                   "Xcode previews: installs and launches a preview build and pipes to what it runs"),
    OnRequestAgent("com.apple.previewshellapp", "com.apple.preview-shell.",
                   "PreviewShell.app: hosts and pipes to the preview builds previewsd runs"),
    OnRequestAgent("com.apple.dt.previewsviewservice", "com.apple.preview-shell-mac.",
                   "PreviewShellMac.app: the same for Mac previews"),
    OnRequestAgent("com.apple.FolderActionsDispatcher", "com.apple.FolderActionsDispatcher.",
                   "runs the AppleScripts attached to a folder"),
)


def on_request_lines() -> list[str]:
    """One ``deny mach-lookup`` naming every prefix in :data:`ON_REQUEST_AGENTS`, tagged :data:`KIND`."""
    prefixes = " ".join(f"(global-name-prefix {quote(agent.prefix)})" for agent in ON_REQUEST_AGENTS)
    return tagged([f"(deny mach-lookup {prefixes})"], KIND)


__all__ = ["KIND", "LAUNCH_AGENTS", "ON_REQUEST_AGENTS", "OnRequestAgent", "on_request_lines"]
