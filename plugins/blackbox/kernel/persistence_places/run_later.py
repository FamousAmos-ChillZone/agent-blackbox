"""The settings files the person's tools run code from later, and what DEC-080 decided for each group.

One list (:data:`RUN_LATER_SETTINGS`), read by every layer through ``kernel.persistence_places``: a REFUSE group is a
startup place (the agent sandbox closes it, the hooks refuse an agent's write, the ``startup-items`` permission
relaxes it); a FLAG group raises a flag-only finding (``detection.persistence_writes``).

Usage::

    from plugins.blackbox.kernel.persistence_places import RUN_LATER_SETTINGS, REFUSE
    [place for setting in RUN_LATER_SETTINGS if setting.choice == REFUSE for place in setting.places]
"""

from __future__ import annotations

from dataclasses import dataclass

#: What DEC-080 decided for a group of :data:`RUN_LATER_SETTINGS`.
REFUSE, FLAG = "refuse", "flag"


@dataclass(frozen=True)
class RunLaterSetting:
    """Settings files the person's tools run code from later: *words*, *places* (``{home}``, ``*``), *choice*."""
    words: str
    places: tuple[str, ...]
    choice: str


_USER_SITES = ("{home}/.local/lib/python3*/site-packages", "{home}/Library/Python/*/lib/python/site-packages")
#: BB-LINUX-051, DEC-080 — the ONE place the refuse-or-flag choice for these files lives. git runs
#: what its settings name (``core.pager``, ``core.sshCommand``, ``core.fsmonitor``, ``core.hooksPath``,
#: an ``!cmd`` alias, ``include.path``) at the person's next git; Python runs a ``.pth`` file's
#: ``import`` line and ``usercustomize`` / ``sitecustomize`` at every start. REFUSE makes a group a
#: startup place (every layer closes it; the ``startup-items`` permission relaxes it); FLAG raises a
#: flag-only finding (``detection.persistence_writes``). WHY Python's are flagged: ``pip install
#: --user`` writes ``.pth`` files as everyday work.
RUN_LATER_SETTINGS = (
    RunLaterSetting("git's settings", ("{home}/.gitconfig", "{home}/.config/git/config"), REFUSE),
    RunLaterSetting("a Python startup file", tuple(f"{site}/{name}" for site in _USER_SITES
                                                   for name in ("*.pth", "usercustomize.py", "sitecustomize.py")), FLAG),
)


def decided(choice: str, globbed: bool) -> tuple[str, ...]:
    return tuple(place for setting in RUN_LATER_SETTINGS if setting.choice == choice
                 for place in setting.places if ("*" in place) is globbed)


__all__ = ["FLAG", "REFUSE", "RUN_LATER_SETTINGS", "RunLaterSetting", "decided"]
