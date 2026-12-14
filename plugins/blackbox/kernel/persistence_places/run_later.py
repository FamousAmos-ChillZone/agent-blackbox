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
    """Settings files the person's tools run code from later: *words*, *places* (``{home}``, ``*``), *choice*, and
    the *systems* (``sys.platform`` prefixes) whose lists carry them — () for every OS."""
    words: str
    places: tuple[str, ...]
    choice: str
    systems: tuple[str, ...] = ()


_USER_SITES = ("{home}/.local/lib/python3*/site-packages", "{home}/Library/Python/*/lib/python/site-packages")
#: BB-LINUX-051, DEC-080 — the ONE place the refuse-or-flag choice for these files lives. git runs
#: what its settings name (``core.pager``, ``core.sshCommand``, ``core.fsmonitor``, ``core.hooksPath``,
#: an ``!cmd`` alias, ``include.path``) at the person's next git; Python runs a ``.pth`` file's
#: ``import`` line and ``usercustomize`` / ``sitecustomize`` at every start. REFUSE makes a group a
#: startup place (every layer closes it; the ``startup-items`` permission relaxes it); FLAG raises a
#: flag-only finding (``detection.persistence_writes``). WHY Python's are flagged: ``pip install
#: --user`` writes ``.pth`` files as everyday work.
#: Claude's desktop app runs every MCP server its config names (a command, as the person, outside every sandbox);
#: an editor runs what its User/settings.json names (a terminal profile, a formatter's path, an extension's server)
#: at its next start (the manager, 2026-12-14). Per OS: each OS's sandbox list holds only its own places, and
#: Linux makes an EMPTY placeholder for a missing refused file — an empty settings.json is an empty settings
#: object to the VS Code family; Claude's desktop app has no Linux build, so it is macOS's only.
_EDITORS = ("Code", "Code - Insiders", "VSCodium", "Cursor", "Windsurf")
MACOS, LINUX = "darwin", "linux"
RUN_LATER_SETTINGS = (
    RunLaterSetting("git's settings", ("{home}/.gitconfig", "{home}/.config/git/config"), REFUSE),
    RunLaterSetting("Claude's desktop app's MCP servers", ("{home}/Library/Application Support/Claude/claude_desktop_config.json",),
                    REFUSE, (MACOS,)),
    RunLaterSetting("an editor's settings", tuple(f"{{home}}/Library/Application Support/{editor}/User/settings.json" for editor in _EDITORS),
                    REFUSE, (MACOS,)),
    RunLaterSetting("an editor's settings", tuple(f"{{home}}/.config/{editor}/User/settings.json" for editor in _EDITORS), REFUSE, (LINUX,)),
    RunLaterSetting("a Python startup file", tuple(f"{site}/{name}" for site in _USER_SITES
                                                   for name in ("*.pth", "usercustomize.py", "sitecustomize.py")), FLAG),
)


def decided(choice: str, globbed: bool, system: str = "") -> tuple[str, ...]:
    """The places of the groups decided *choice* (wildcards or not, *globbed*): every OS's groups, or with
    *system* only the groups of that OS."""
    return tuple(place for setting in RUN_LATER_SETTINGS if setting.choice == choice
                 and (system in setting.systems if system else not setting.systems)
                 for place in setting.places if ("*" in place) is globbed)


__all__ = ["FLAG", "LINUX", "MACOS", "REFUSE", "RUN_LATER_SETTINGS", "RunLaterSetting", "decided"]
