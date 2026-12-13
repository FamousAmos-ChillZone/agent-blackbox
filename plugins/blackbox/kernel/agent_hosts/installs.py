"""The installed code that CALLS Blackbox's hooks — THE one list every layer guards (LES-137).

WHY (scorecard row M-A9, LOOP-002 cycle 5): self-protection kept Blackbox's folders, every agent's
hook config and the shell startup files, but not the program that reads that config and runs the
hooks. An agent that rewrote it (the installed Hermes's ``model_tools.py``, a ``.pth`` in its venv,
the ``hermes`` launcher, Claude Code's own ``cli.js``) started the next session with the hooks
skipped or answered "allow" while the hook config still read intact — so "an agent's hooks are on"
stayed green while no hook ran. ATT&CK T1574 (Hijack Execution Flow) and CWE-427 name the class.

What is listed, per person (``home``):

* the installed Hermes — the whole ``$HERMES_HOME/hermes-agent`` copy, venv included (a module or
  ``.pth`` made beside the existing ones runs too, as BB-045 found for Blackbox's own venv);
* the Hermes launchers in ``~/.local/bin`` — ONLY ``hermes``, ``hermes-agent`` and ``hermes-acp``:
  the rest of that folder is the person's own programs and stays theirs (``kernel.persistence_places
  .user_path_folders`` judges it apart);
* each agent's own install that its vendor's installer puts in the home (:data:`NATIVE_INSTALLS`);
* each catalogued agent's npm package (``Host.packages``) in every per-user global package folder
  (:data:`NPM_GLOBAL_FOLDERS`). A system prefix (Homebrew's ``lib``) is judged with the other
  program places (``persistence_places.HOMEBREW_OWNED``).

A source checkout of Hermes a developer works in is NOT listed: only the copy the person runs.

Usage::

    from plugins.blackbox.kernel import agent_hosts
    agent_hosts.hook_callers(Path.home(), constants.hermes_root())   # absolute patterns, fnmatch-style
"""

from __future__ import annotations

from pathlib import Path

#: The Hermes launchers its installer links into ``~/.local/bin`` (``hermes_cli._launchers``).
HERMES_LAUNCHERS = ("hermes", "hermes-agent", "hermes-acp")
#: The installed Hermes copy under ``$HERMES_HOME`` (its installer's ``repo`` folder).
HERMES_INSTALL = "hermes-agent"
#: Agent installs a vendor's own installer puts in the home, by agent id (relative to the home).
NATIVE_INSTALLS = {
    "claude-code": (".local/share/claude",),           # Claude Code's native installer: versions/<v>/…
    "cursor": (".local/share/cursor-agent",),           # the Cursor CLI's installer: versions/<v>/…
    # opencode's install script puts its program in .opencode/bin. WHY the bin folder and not .opencode:
    # a place one level under the home is overlapped by any "*/<x>" word (a cron schedule) read as a path.
    "opencode": (".opencode/bin",),
}
#: Per-user global npm package folders (relative to the home): a custom ``npm prefix`` the npm docs
#: suggest, ``~/.local``, nvm's per-version prefixes, Volta's images, and pnpm's and bun's globals.
NPM_GLOBAL_FOLDERS = (
    ".npm-global/lib/node_modules", ".npm-packages/lib/node_modules", ".local/lib/node_modules",
    ".nvm/versions/node/*/lib/node_modules", ".volta/tools/image/packages/*/lib/node_modules",
    ".local/share/pnpm/global/*/node_modules", "Library/pnpm/global/*/node_modules",
    ".bun/install/global/node_modules",
)


def hook_callers(home: Path, hermes_root: Path, packages: tuple[str, ...]) -> tuple[str, ...]:
    """Every place of installed code that calls the hooks, as absolute patterns. *packages*: the npm
    package names to list (``agent_hosts.hook_callers`` passes every catalogued agent's)."""
    places = [str(hermes_root / HERMES_INSTALL)]
    places += [str(home / ".local" / "bin" / name) for name in HERMES_LAUNCHERS]
    places += [str(home / folder) for folders in NATIVE_INSTALLS.values() for folder in folders]
    places += [str(home / folder / package) for folder in NPM_GLOBAL_FOLDERS for package in packages]
    return tuple(dict.fromkeys(places))
