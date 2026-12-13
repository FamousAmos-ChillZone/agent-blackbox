"""The person's moved config and data folders (audit #1, XDG Base Directory spec): systemd's user
units, environment.d, user tmpfiles, autostart, D-Bus services and the rest live under
``$XDG_CONFIG_HOME`` (default ``~/.config``) and ``$XDG_DATA_HOME`` (default ``~/.local/share``).
The persistence lists name the defaults; :func:`moved` adds each place again under a moved folder,
so both spellings are refused, closed and watched.

The values are read from this process's environment AND from environment.d itself (round 8
e095d3): the policy is rendered by whichever process asks — the dashboard, a Hermes session started
from a terminal — and one that never inherited the user manager's environment closed only the
defaults, so a folder moved there stayed open. environment.d's ``$HOME`` / ``${HOME}`` are expanded,
and a leading ``~/`` is taken as the home (systemd does not expand it, but closing one more folder
costs nothing). A value that is empty, relative or the default itself adds nothing (the spec: a
relative value is invalid and ignored).

Usage::

    folders = moved(LINUX_PERSISTENCE_FOLDERS)     # each "{home}/.config/…" also under $XDG_CONFIG_HOME
"""

from __future__ import annotations

import glob
import os

from ..bounded_files import read_small_text

#: The default folder, as the lists spell it, and the variable that moves it.
DEFAULTS = (("{home}/.config", "XDG_CONFIG_HOME"), ("{home}/.local/share", "XDG_DATA_HOME"))
#: Where environment.d is read from (environment.d(5)): the person's folder and the system's.
ENVIRONMENT_D = ("{home}/.config/environment.d", "/etc/environment.d", "/run/environment.d", "/usr/local/lib/environment.d",
                 "/usr/lib/environment.d")
#: The most environment.d files read, and the most bytes of each.
MAX_FILES, MAX_FILE_BYTES = 64, 64 * 1024


def environment_d_values(variable: str, home: str) -> list[str]:
    """Every value environment.d gives *variable* for the person at *home*, expanded."""
    values = []
    for folder in ENVIRONMENT_D:
        for name in sorted(glob.glob(os.path.join(folder.replace("{home}", home), "*.conf")))[:MAX_FILES]:
            for line in (read_small_text(name, MAX_FILE_BYTES) or "").splitlines():
                key, _, value = line.strip().partition("=")
                if key.strip() == variable and value:
                    value = value.strip().strip('"').strip("'").replace("${HOME}", home).replace("$HOME", home)
                    values.append(home + value[1:] if value.startswith("~/") else value)
    return values


def moved(paths: tuple[str, ...], environ: dict[str, str] | None = None) -> tuple[str, ...]:
    """*paths* and, for each under a default folder that the environment or environment.d moves,
    the same place under the moved folder (absolute, normalised); order kept, no repeats. A given
    *environ* (tests) is read alone."""
    home = os.path.normpath(os.path.expanduser("~"))
    out = list(paths)
    for default, variable in DEFAULTS:
        values = [(os.environ if environ is None else environ).get(variable, "")]
        if environ is None:
            values += environment_d_values(variable, home)
        for value in values:
            if not value.startswith("/"):
                continue
            target = os.path.normpath(value)
            if target in (default.replace("{home}", home), "/"):
                continue
            out += [target + path[len(default):] for path in paths if path == default or path.startswith(default + "/")]
    return tuple(dict.fromkeys(out))


__all__ = ["DEFAULTS", "ENVIRONMENT_D", "MAX_FILES", "MAX_FILE_BYTES", "environment_d_values", "moved"]
