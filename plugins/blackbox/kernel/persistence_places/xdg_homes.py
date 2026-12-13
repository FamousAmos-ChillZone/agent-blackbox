"""The person's moved config and data folders (audit #1, XDG Base Directory spec): systemd's user
units, environment.d, user tmpfiles, autostart, D-Bus services and the rest live under
``$XDG_CONFIG_HOME`` (default ``~/.config``) and ``$XDG_DATA_HOME`` (default ``~/.local/share``).
The persistence lists name the defaults; :func:`moved` adds each place again under a moved folder,
so both spellings are refused, closed and watched.

The values are read from this process's environment: the dashboard is a user service, so it holds
the user manager's environment — the one systemd and the desktop read these from — and a hook runs
with the agent's, which it inherited from the person. A value that is empty, relative or the default
itself adds nothing (the spec: a relative value is invalid and ignored).

Usage::

    folders = moved(LINUX_PERSISTENCE_FOLDERS)     # each "{home}/.config/…" also under $XDG_CONFIG_HOME
"""

from __future__ import annotations

import os

#: The default folder, as the lists spell it, and the variable that moves it.
DEFAULTS = (("{home}/.config", "XDG_CONFIG_HOME"), ("{home}/.local/share", "XDG_DATA_HOME"))


def moved(paths: tuple[str, ...], environ: dict[str, str] | None = None) -> tuple[str, ...]:
    """*paths* and, for each under a default folder that the environment moves, the same place under
    the moved folder (absolute, normalised); order kept, no repeats."""
    environ = os.environ if environ is None else environ
    out = list(paths)
    for default, variable in DEFAULTS:
        value = environ.get(variable, "")
        if not value.startswith("/"):
            continue
        target = os.path.normpath(value)
        home = os.path.normpath(os.path.expanduser("~"))
        if target in (default.replace("{home}", home), "/"):
            continue
        out += [target + path[len(default):] for path in paths if path == default or path.startswith(default + "/")]
    return tuple(dict.fromkeys(out))


__all__ = ["DEFAULTS", "moved"]
