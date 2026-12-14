"""Which process is asking the dashboard, from the connection it came in on — and whether it is a real web browser.

WHY (reviews of the browser-pairing fix, HIGH): any local program could start a browser pairing and,
if the person typed their password at a prompt that did not say who asked, take the dashboard's
change token. Then a binary an agent built and NAMED firefox, started detached, paired: the name and
path were the whole check. A pairing is now tied to the PROCESS holding the client end of the
connection (the kernel's answer, as the hook sender proof reads it, DEC-144), and it is a browser
only by what an agent can not make: on macOS the running code's SIGNATURE (Apple's anchor for Safari
and WebKit, the maker's team for the others), on Linux a system install only root can change
(``platform.browser_signer``). WebKit's network process serves every app's web view, an agent's own
included, so it counts only for the app macOS holds responsible for it, judged the same way
(``platform.responsible_pid``). No agent may be among the asker's parents. The prompt names the signer.

A real browser run for a program to drive (remote debugging, headless, Marionette, Playwright's pipes,
an injected library) may not pair either (:data:`AUTOMATION_FLAGS`, :data:`AUTOMATION_VARIABLES`, read
across its process tree and the process answering for it).

What this can not tell (stated): a REAL browser an agent started detached through the system's
launcher (``open -a``) with no automation flag; on Linux, one detached so far that no agent is left in
its ancestry (its session or start-time chain is not read yet). The prompt naming it, one open pairing at a time and a cool-down keep that
visible and slow.

Usage::

    asker = who_asks(client_port, dashboard_port)
    asker.may_pair     # a real browser, not started by an agent
    asker.label        # "Google Chrome (pid 812)" / "python3 (pid 4410)" / "an unknown program"
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from ...kernel import protected_defaults
from .. import observe   # the package's own ancestry and classify (this module is loaded after it)
from . import platform


@dataclass(frozen=True)
class Asker:
    """The process asking: *pid* (0 = could not tell), its kernel *program* path, the browser *signer*
    that vouches for it ("" when none), the *agent* id it descends from ("" when none) and whether its
    parents could be *read* (an ancestry this system can not answer is never taken as "no agent")."""

    pid: int
    program: str
    signer: str
    agent: str
    read: bool = True
    automated: str = ""   # the automation flag or injection variable its process tree runs with ("" = none)

    @property
    def browser(self) -> bool:
        return bool(self.signer)

    @property
    def may_pair(self) -> bool:
        return bool(self.pid) and self.browser and not self.agent and self.read and not self.automated

    @property
    def label(self) -> str:
        if not self.pid:
            return "an unknown program"
        return f"{self.signer or os.path.basename(self.program) or 'a program'} (pid {self.pid})"

    @property
    def why_not(self) -> str:
        """Why this asker may not pair ("" when it may)."""
        if not self.pid:
            return "Blackbox could not tell which program asked"
        if self.agent:
            return f"{self.label} was started by an AI agent ({self.agent})"
        if not self.read:
            return f"Blackbox could not read which programs started {self.label}"
        if self.automated:
            what = "on a profile Blackbox does not know" if "profile" in self.automated else "in automation mode"
            return f"{self.label} runs {what} ({self.automated}): a program may be driving it"
        return "" if self.browser else f"{self.label} is not a web browser signed by its maker"


def signer_of(pid: int) -> str:
    """The browser that vouches for *pid*: its own signer, and — when another process answers for it
    (WebKit's network process, a browser's helper) — that one's, which must be a browser, never WebKit."""
    own = platform.browser_signer(pid)
    if not own:
        return ""
    responsible = platform.responsible_pid(pid)
    vouching = own if responsible == pid else platform.browser_signer(responsible)
    return vouching if vouching != "WebKit" else ""


#: A browser run for a program to drive (G2.3: DevTools, Marionette, Playwright's pipes, WebDriver) — the
#: flag's name before any ``=`` — and the variables that make one, or that inject code into it.
AUTOMATION_FLAGS = frozenset({"--remote-debugging-port", "--remote-debugging-pipe", "--remote-debugging-address",
                              "--remote-debugging-socket-name", "--headless", "--enable-automation", "--marionette",
                              "-marionette", "--remote-allow-origins", "-juggler", "-juggler-pipe", "--juggler-pipe",
                              "-remote-debugging-port", "--start-debugger-server", "-start-debugger-server",
                              "--test-type", "--remote-debugger-port", "--load-extension", "--disable-extensions-except"})
#: The flags that name the profile a browser runs on: a profile outside the browser's own folders may hold an
#: agent's extension, policy or preferences (review of af9d1e6339).
PROFILE_FLAGS = frozenset({"--user-data-dir", "-profile", "--profile"})
#: The variables that load code into a browser: allowed only as the person's login session set them.
INJECTION_VARIABLES = frozenset({"LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES"})
AUTOMATION_VARIABLES = ("MOZ_MARIONETTE", "MOZ_AUTOMATION", "MOZ_REMOTE_SETTINGS_DEVTOOLS", "LD_PRELOAD", "LD_AUDIT",
                        "DYLD_INSERT_LIBRARIES")


def _own_profile(path: str) -> bool:
    real = os.path.realpath(os.path.expanduser(path))
    return any(real == root or real.startswith(root + os.sep)
               for root in (os.path.realpath(os.path.expanduser(each)) for each in protected_defaults.BROWSER_PROFILE_ROOTS))


#: A profile flag and its value, up to the next flag: a command line read from the process table is one
#: string, and a profile path holds spaces (``Application Support``, ``Profile 2``).
_PROFILE = re.compile(r"(?:^|\s)(--user-data-dir|--profile|-profile)(?:=|\s+)(.+?)(?=\s+--?[A-Za-z]|$)")


def _profile_elsewhere(command: str) -> str:
    """The profile flag in *command* that points outside the browser's own profile folders ("" = none)."""
    for found in _PROFILE.finditer(command):
        if not _own_profile(found.group(2).strip().strip("'\"")):
            return f"{found.group(1)} outside the browser's own profiles"
    return ""


def _set_by_login_session(pid: int, name: str, value: str) -> bool:
    """True when *value* of *name* is what the person's login session leader carries (gtk3-nocsd, mangohud)."""
    try:
        leader = os.getsid(pid)
    except (OSError, AttributeError):
        return False
    return leader > 0 and leader != pid and platform.process_variable(leader, name) == value


def automation_of(pids: list[int], commands: list[str]) -> str:
    """The automation flag, the extension flag or the outside profile in any of *commands* (the asker's
    process tree), or the automation variable — or an injection variable the login session did not set —
    in any of *pids*; "" when none is."""
    for command in commands:
        words = command.split()
        flag = next((word.split("=", 1)[0] for word in words if word.split("=", 1)[0] in AUTOMATION_FLAGS), "")
        if flag or (flag := _profile_elsewhere(command)):
            return flag
    for pid in dict.fromkeys(pids):
        for name in AUTOMATION_VARIABLES:
            value = platform.process_variable(pid, name)
            if value and not (name in INJECTION_VARIABLES and _set_by_login_session(pid, name, value)):
                return name
    return ""


def who_asks(client_port: int, server_port: int) -> Asker:
    """The process holding the client end of the connection from *client_port* to *server_port*."""
    pid = platform.connection_owner(int(client_port), int(server_port)) if client_port and server_port else None
    if not pid:
        return Asker(0, "", "", "")
    chain = observe.ancestry(pid)
    agent = next((host.id for proc in (chain or {}).values() if (host := observe.classify(proc.command)) is not None), "")
    responsible = platform.responsible_pid(pid)
    commands = [proc.command for proc in (chain or {}).values()] + [" ".join(platform.process_argv(responsible))]
    automated = automation_of([pid, responsible, *(chain or {})], commands)
    return Asker(pid, platform.process_path(pid), signer_of(pid), agent, read=chain is not None, automated=automated)


__all__ = ["AUTOMATION_FLAGS", "AUTOMATION_VARIABLES", "INJECTION_VARIABLES", "PROFILE_FLAGS", "Asker", "automation_of", "signer_of", "who_asks"]
