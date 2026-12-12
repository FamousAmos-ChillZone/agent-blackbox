"""The shell launchers that start a program inside the profile: one per command-line agent (first on
the person's PATH), the Hermes agent's sandboxed shells and its ``execute_code`` interpreter launcher.
The scripts are the POSIX ports' shared ones (``platform/posix_scripts.py``); macOS's runner is
``sandbox-exec -f <profile>``.

Usage::

    launcher_script("claude", here, profile, canary)
    shell_shim("bash", here, profile, canary, launchers)
    command_shim(profile, canary, launchers)
"""

from __future__ import annotations

from .. import posix_scripts
from ..posix_scripts import ONCE_MINUTES, PROJECT_INDEX, RUN_INFIX, quote_shell, with_tools
from .profile import EGRESS_BEGIN, EGRESS_END, EGRESS_PORT_MARK, PROFILE_SUFFIX, SANDBOX_EXEC
from .tools import tools_dir

#: Allow once for a profile's permission: ``<profile>.once.sb`` beside the profile the launch picks
#: (``posix_scripts.pick_profile``).
ONCE_SUFFIX = ".once" + PROFILE_SUFFIX
SUFFIXES = posix_scripts.Suffixes(PROFILE_SUFFIX, ONCE_SUFFIX)
#: What the person's terminal is told when an agent with an internet limit starts while its proxy
#: does not answer (the dashboard's words too).
EGRESS_OFF = "Internet limit is off: the proxy is not answering"
#: How long the launcher waits for the agent's proxy to answer, in seconds.
EGRESS_WAIT_SECONDS = 1
#: Starts a program inside ``$1`` (the profile). A profile with an internet limit names its proxy
#: port (``; egress-port N``): when the proxy answers, the program's tools are pointed at it
#: (``HTTPS_PROXY`` and the like, and git over ssh through ``nc -X connect`` unless the person set
#: ``GIT_SSH_COMMAND``); when it does not, the program starts WITHOUT the limit's fenced lines
#: (fail-open: an agent always starts) and the terminal says so. WHY ``sandbox-exec -p`` and not a
#: second profile file: the text never touches a folder a sandboxed agent can write, so no other
#: agent can swap it between the check and the start. Run as ``/bin/sh -c`` with the profile as ``$1``.
EGRESS_RUN = f"""p=$1; shift
port=$(/usr/bin/sed -n 's/^{EGRESS_PORT_MARK}\\([0-9][0-9]*\\)$/\\1/p' "$p" | /usr/bin/head -n 1)
if [ -z "$port" ]; then exec {SANDBOX_EXEC} -f "$p" "$@"; fi
if /usr/bin/nc -z -G {EGRESS_WAIT_SECONDS} 127.0.0.1 "$port" >/dev/null 2>&1; then
  u="http://127.0.0.1:$port"; local_hosts="localhost,127.0.0.1,::1"
  export HTTPS_PROXY="$u" https_proxy="$u" HTTP_PROXY="$u" http_proxy="$u" ALL_PROXY="$u" all_proxy="$u"
  export NO_PROXY="$local_hosts" no_proxy="$local_hosts"
  [ -n "$GIT_SSH_COMMAND" ] || export GIT_SSH_COMMAND="ssh -o \\"ProxyCommand=/usr/bin/nc -X connect -x 127.0.0.1:$port %h %p\\""
  exec {SANDBOX_EXEC} -f "$p" "$@"
fi
echo "blackbox: {EGRESS_OFF}" >&2
exec {SANDBOX_EXEC} -p "$(/usr/bin/sed '/^{EGRESS_BEGIN}$/,/^{EGRESS_END}$/d' "$p")" "$@"
"""
#: How a launcher starts a program inside the profile.
RUNNER = "/bin/sh -c " + posix_scripts.quote_shell(EGRESS_RUN) + ' blackbox-sandbox "$profile"'


def pick_profile() -> str:
    """The project-profile pick (``posix_scripts.pick_profile``) for Seatbelt profiles."""
    return posix_scripts.pick_profile(SUFFIXES)


def launcher_script(command: str, here: str, profile: str, canary: str) -> str:
    """The launcher first on PATH for *command* (``posix_scripts.launcher_script``), with the
    sandbox's tools (``<here>/sandbox-tools``) first on the sandboxed PATH."""
    return posix_scripts.launcher_script(command, here, profile, RUNNER, tools_dir(here), SUFFIXES, canary)


def shell_shim(shell: str, here: str, profile: str, canary: str, launchers: str = "") -> str:
    """The Hermes agent's sandboxed *shell* (``posix_scripts.shell_shim``); *launchers*: the folder
    whose ``sandbox-tools`` go first on the sandboxed shell's PATH."""
    return posix_scripts.shell_shim(shell, here, profile, RUNNER, tools_dir(launchers) if launchers else "", SUFFIXES, canary)


def command_shim(profile: str, canary: str, launchers: str = "") -> str:
    """The Hermes agent's ``execute_code`` interpreter launcher (``posix_scripts.command_shim``)."""
    return posix_scripts.command_shim(profile, RUNNER, tools_dir(launchers) if launchers else "", SUFFIXES, canary)


__all__ = [
    "EGRESS_OFF",
    "EGRESS_RUN",
    "EGRESS_WAIT_SECONDS",
    "ONCE_MINUTES",
    "ONCE_SUFFIX",
    "PROJECT_INDEX",
    "RUNNER",
    "RUN_INFIX",
    "SUFFIXES",
    "command_shim",
    "launcher_script",
    "pick_profile",
    "quote_shell",
    "shell_shim",
    "with_tools",
]
