"""Per-user launch agents that start work on request: refused to every sandboxed agent (DOM-007 N2.12;
LOOP-PENDING-c12654 cycle 1; Ivan's red test 0ebd79e407).

The agent attack: a launch agent of the person's session runs OUTSIDE any Seatbelt profile, and launchd
starts it on the first lookup of one of its Mach services. When that service installs, launches or
pipes to a program for its caller, a sandboxed agent that looks it up has code run outside its
sandbox, the same class as the AppleEvents and launchd rows. Xcode's previews daemon is the measured
case: ``installservice`` installs and launches a preview build, the pipe services talk to what it runs.

:data:`ON_REQUEST_AGENTS` is the ONE list (LES-137): each launch agent by its plist label, the prefix
prefixes of its Mach services and why. Every service it registers is refused by prefix, so a service
added in a later macOS is covered too; the drift test proves the prefixes cover every Mach service the
plist on this Mac declares. None of them serves command-line work: previews, Folder Actions, Shortcuts,
Siri, App Intents, installers and the App Store belong to the person's apps, not an agent's shell.
Every other stock agent is listed as reviewed (:func:`reviewed`); the input-method launcher stays open
on purpose (a GUI editor in the sandbox needs the person's input methods).

Usage::

    on_request_lines()   # the profile's refusals, rendered with the never-list
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import NamedTuple

from .sbpl import quote, tagged

KIND = "launch-agents"
#: Where macOS keeps the per-user launch agents' plists (read by the drift test).
LAUNCH_AGENTS = "/System/Library/LaunchAgents"


class OnRequestAgent(NamedTuple):
    """One launch agent: its plist label, the names that cover every one of its Mach services (one ending
    in ``.`` is a family prefix, any other an exact name: a bare prefix like ``com.apple.siri`` would
    also refuse other agents' services), and why it is refused."""

    label: str
    prefixes: tuple[str, ...]
    why: str


ON_REQUEST_AGENTS = (
    OnRequestAgent("com.apple.dt.previewsd", ("com.apple.dt.previewsd.",),
                   "Xcode previews: installs and launches a preview build and pipes to what it runs"),
    OnRequestAgent("com.apple.previewshellapp", ("com.apple.preview-shell.",),
                   "PreviewShell.app: hosts and pipes to the preview builds previewsd runs"),
    OnRequestAgent("com.apple.dt.previewsviewservice", ("com.apple.preview-shell-mac.",),
                   "PreviewShellMac.app: the same for Mac previews"),
    OnRequestAgent("com.apple.FolderActionsDispatcher", ("com.apple.FolderActionsDispatcher.",),
                   "runs the AppleScripts attached to a folder"),
    OnRequestAgent("com.apple.siriactionsd", ("com.apple.shortcuts.", "com.apple.siri.VoiceShortcuts.", "com.apple.siriactionsd.",
                                              "com.apple.aps.siriactionsd", "com.apple.private.alloy.shortcuts-idswake",
                                              "com.apple.usernotifications.delegate.com.apple.shortcuts"),
                   "runs Shortcuts for its caller, a Run Shell Script action included (only /usr/bin/shortcuts was refused)"),
    OnRequestAgent("com.apple.assistant_service", ("com.apple.siri.execution_service", "com.apple.siri.encore_xpc_service",
                                                   "com.apple.siri.flowtools_xpc_service", "com.apple.siri.shared_flow_plugin_service",
                                                   "com.apple.assistant_service"),
                   "Siri's execution service: carries out requests (open apps, run intents) for its caller"),
    OnRequestAgent("com.apple.linkd", ("com.apple.linkd.",),
                   "App Intents: runs other apps' intents (actions) and auto-shortcuts for its caller"),
    OnRequestAgent("com.apple.siriappintentsd", ("com.apple.private.siriappintentsd.",),
                   "runs App Intents for Siri: other apps' actions, as App Intents' linkd does"),
    OnRequestAgent("com.apple.installd.user", ("com.apple.installd.user",), "installs packages in the person's session"),
    OnRequestAgent("com.apple.dt.CommandLineTools.installondemand", ("com.apple.dt.CommandLineTools.installondemand",),
                   "downloads and installs the developer tools, showing the person a dialog"),
    OnRequestAgent("com.apple.installerauthagent", ("com.apple.installerauthagent",),
                   "asks the person for an administrator's rights on an installer's behalf (a password dialog)"),
    OnRequestAgent("com.apple.appstoreagent", ("com.apple.ondemandd.", "com.apple.appstored.", "com.apple.appstoreagent", "com.apple.appstoreagent.",
                                               "com.apple.storekitservice", "com.apple.aps.appstoreagent",
                                               "com.apple.usernotifications.delegate.com.apple.AppStore"),
                   "installs and launches apps and on-demand resources from the App Store"),
    OnRequestAgent("com.apple.SafariLaunchAgent", ("com.apple.SafariLaunchAgent", "com.apple.SafariLaunchAgent."), "starts Safari for its caller"),
)
#: The same class as XPC services bundled in Apple's frameworks: launchd starts one for whatever process
#: looks it up by its XPC service name (not a global name, so the refusals above do not reach it). Prefix ->
#: why (Theo on 32a95efdf5; measured on macOS 27.2.1 from each framework's XPCServices bundle ids).
ON_REQUEST_XPC_SERVICES = (
    ("com.apple.WorkflowKit.", "Shortcuts' own runners: BackgroundShortcutRunner, MacHelper, ShortcutsFileAccessHelper run a shortcut, "
                               "a Run Shell Script action included"),
    ("com.apple.AppStoreDaemon.", "the App Store daemon's services, privileged ones among them (StorePrivilegedTaskService, "
                                  "StorePrivilegedODRService): install and launch for their caller"),
    ("com.apple.automator.xpc.", "Automator's workflowServiceRunner: runs a workflow, a Run Shell Script action included"),
)
#: Bundled XPC services whose names say shortcut or workflow and are reviewed as NOT running work for a
#: caller (bundle id -> why): the drift test needs every such name refused or here.
REVIEWED_XPC_SERVICES = {
    "com.apple.WorkflowUI.FocusConfigurationXPCServiceMac": "the Focus filter configuration screen; runs nothing for its caller",
}
#: Every other stock per-user launch agent with Mach services, reviewed as NOT starting work for a caller
#: (label -> why), in :data:`REVIEWED_FILE`. The drift test reads this Mac's plists and fails on an agent
#: in neither list (LES-207: the scope is /System/Library/LaunchAgents, named), so a new macOS's agent must
#: be classified before it passes.
REVIEWED_FILE = "on_request_reviewed.json"


def reviewed() -> dict[str, str]:
    """The reviewed-not-on-request agents (label -> why), from :data:`REVIEWED_FILE` beside this module."""
    return json.loads((Path(__file__).with_name(REVIEWED_FILE)).read_text(encoding="utf-8-sig"))["agents"]


def on_request_lines() -> list[str]:
    """The refusals, tagged :data:`KIND`: every name in :data:`ON_REQUEST_AGENTS` (global names) and every prefix in
    :data:`ON_REQUEST_XPC_SERVICES` (XPC service names)."""
    prefixes = " ".join(f"(global-name-prefix {quote(name)})" if name.endswith(".") else f"(global-name {quote(name)})"
                        for agent in ON_REQUEST_AGENTS for name in agent.prefixes)
    xpc = " ".join(f"(xpc-service-name-prefix {quote(prefix)})" for prefix, _ in ON_REQUEST_XPC_SERVICES)
    return tagged([f"(deny mach-lookup {prefixes})", f"(deny mach-lookup {xpc})"], KIND)


__all__ = ["KIND", "LAUNCH_AGENTS", "ON_REQUEST_AGENTS", "ON_REQUEST_XPC_SERVICES", "REVIEWED_FILE", "REVIEWED_XPC_SERVICES", "OnRequestAgent", "on_request_lines", "reviewed"]
