"""Which process is asking the dashboard, from the connection it came in on — and whether it is a web browser.

WHY (review of the browser-pairing fix, HIGH): any local program could start a browser pairing and,
if the person typed their password at a prompt that did not say who asked, take the dashboard's
change token. A pairing is now tied to the PROCESS holding the client end of the connection (the
kernel's answer, as the hook sender proof reads it, DEC-144), and only a web browser or web view
that no agent started may pair: Blackbox's own programs read the token from their key file and never
pair. The prompt names the program and its pid.

What this can not tell (stated): a real browser an agent launched detached from itself (through the
system's launcher, so no agent is its ancestor) looks like the person's. The prompt naming it, one
open pairing at a time and a cool-down keep that visible and slow.

Usage::

    asker = who_asks(client_port, dashboard_port)
    asker.may_pair     # a browser, not started by an agent
    asker.label        # "Google Chrome (pid 812)" / "python3 (pid 4410)" / "an unknown program"
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from .. import observe   # the package's own ancestry and classify (this module is loaded after it)
from . import platform

#: The programs that are web browsers or web views, by the kernel's path of the process holding the
#: connection: an app bundle of a known browser (its helpers included), WebKit's network process
#: (Safari and every WKWebView), WebKitGTK's, and the Linux browsers' own programs.
_BROWSER_BUNDLE = re.compile(r"/(Safari|Google Chrome(?: Beta| Canary| Dev)?|Chromium|Brave Browser|Microsoft Edge|Firefox"
                             r"(?: Developer Edition| Nightly)?|Arc|Opera|Vivaldi|Orion)\.app/")
_BROWSER_PROGRAMS = frozenset({"com.apple.WebKit.Networking", "WebKitNetworkProcess", "firefox", "firefox-bin", "firefox-esr",
                               "chrome", "chromium", "chromium-browser", "brave", "msedge", "opera", "vivaldi-bin"})


@dataclass(frozen=True)
class Asker:
    """The process asking: *pid* (0 = could not tell), its kernel *program* path, whether it is a
    *browser*, the *agent* id it descends from ("" when none) and whether its parents could be
    *read* (an ancestry this system can not answer is never taken as "no agent")."""

    pid: int
    program: str
    browser: bool
    agent: str
    read: bool = True

    @property
    def may_pair(self) -> bool:
        return bool(self.pid) and self.browser and not self.agent and self.read

    @property
    def label(self) -> str:
        if not self.pid:
            return "an unknown program"
        name = _BROWSER_BUNDLE.search(self.program)
        return f"{name.group(1) if name else os.path.basename(self.program) or 'a program'} (pid {self.pid})"

    @property
    def why_not(self) -> str:
        """Why this asker may not pair ("" when it may)."""
        if not self.pid:
            return "Blackbox could not tell which program asked"
        if self.agent:
            return f"{self.label} was started by an AI agent ({self.agent})"
        if not self.read:
            return f"Blackbox could not read which programs started {self.label}"
        return "" if self.browser else f"{self.label} is not a web browser"


def is_browser(program: str) -> bool:
    return bool(_BROWSER_BUNDLE.search(program)) or os.path.basename(program) in _BROWSER_PROGRAMS


def who_asks(client_port: int, server_port: int) -> Asker:
    """The process holding the client end of the connection from *client_port* to *server_port*."""
    pid = platform.connection_owner(int(client_port), int(server_port)) if client_port and server_port else None
    if not pid:
        return Asker(0, "", False, "")
    program = platform.process_path(pid)
    chain = observe.ancestry(pid)
    agent = next((host.id for proc in (chain or {}).values() if (host := observe.classify(proc.command)) is not None), "")
    return Asker(pid, program, is_browser(program), agent, read=chain is not None)


__all__ = ["Asker", "is_browser", "who_asks"]
