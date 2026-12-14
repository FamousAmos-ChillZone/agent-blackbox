"""Each agent's install as Blackbox RECORDED it: what "the agent's own program" means for a hook event (BB-074).

WHY: DEC-144's last condition believes a hook event only when one of the runner's parents is the agent's OWN
program. Judged by a list of known places alone (``installs.is_agents_program``: the native installers, npm
under nvm, fnm, asdf, mise, Volta…), a Claude Code installed with npm under Node's official tarball
(``~/m5/node``) or any other prefix was "not its own install", and every real event was refused — Blackbox was
blind to a real agent (Mira, live round M4, 2026-12-14). So the install is also decided from what was recorded:
the person's command (``~/.local/bin/claude`` first — a guarded place — then the PATH) followed to its real
file, and the npm package folder above it whose ``package.json`` names the agent's package
(``@anthropic-ai/claude-code``); a real file itself when it came from a guarded command folder and belongs to
no package.

When (trust on first use, as an interpreter's hash, ``runner_record.hashes``): an agent's install is recorded
when none is; the person's own Protect re-trusts (*retrust*); the hook watch's rewrite keeps the record and adds
nothing, so a program planted later is not believed. The record lives in ``judge-here.json`` in Blackbox's home
(a self-protection place), and every recorded install joins the hook-caller places every layer guards
(``agent_hosts.hook_callers``): an agent may not rewrite the code that runs the hooks.

Usage::

    to_record(BY_ID.values(), retrust=False)   # {"claude-code": ["/Users/a/m5/node/lib/node_modules/@anthropic-ai/claude-code"]}
    believes(program, "claude-code")            # inside a recorded install
    places()                                    # every recorded install, for the guard
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Iterable, Protocol

from ..bounded_files import read_small_text
from . import runner_record
from .installs import COMMAND_FOLDERS, SYSTEM_PROGRAM_ROOTS

#: The record's key in ``judge-here.json``.
INSTALLS_KEY = "agent_installs"
#: How far above a program its package's ``package.json`` is looked for, and the most of one read.
MAX_PARENTS = 8
MAX_PACKAGE_JSON = 64 * 1024


class _Agent(Protocol):
    id: str
    programs: tuple[str, ...]
    packages: tuple[str, ...]


def recorded() -> dict[str, tuple[str, ...]]:
    """Every agent's recorded installs (absolute real paths)."""
    listed = runner_record._record().get(INSTALLS_KEY)
    if not isinstance(listed, dict):
        return {}
    return {str(agent): tuple(str(path) for path in paths if isinstance(path, str) and os.path.isabs(path))
            for agent, paths in listed.items() if isinstance(paths, list)}


def to_record(agents: Iterable[_Agent], retrust: bool = False) -> dict[str, list[str]]:
    """What to record: an agent's recorded installs kept, found afresh only for an agent with none — or for
    every agent when the person re-trusts (*retrust*)."""
    known = {} if retrust else recorded()
    out: dict[str, list[str]] = {}
    for agent in agents:
        found = list(known.get(agent.id, ())) or discover(agent)
        if found:
            out[agent.id] = found
    return out


def discover(agent: _Agent, home: Path | None = None) -> list[str]:
    """*agent*'s install as the person's command reaches it: its npm package folder, or the real file a guarded
    command folder points at. A system program (``/usr``, Homebrew…) is judged by ``installs`` already."""
    home = home or Path.home()
    guarded = [str(home / folder / program) for program in agent.programs for folder in COMMAND_FOLDERS]
    folders = [folder for folder in os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(folder)]
    on_path = [os.path.join(folder, program) for program in agent.programs for folder in folders]
    out: list[str] = []
    for candidate in dict.fromkeys([*guarded, *on_path]):
        if not os.path.exists(candidate):
            continue
        real = os.path.realpath(candidate)
        if any(real == root or real.startswith(root + "/") for root in SYSTEM_PROGRAM_ROOTS):
            continue
        package = _package_folder(real, agent.packages)
        if package:
            out.append(package)
        elif candidate in guarded and os.path.isfile(real):
            out.append(real)
    return list(dict.fromkeys(out))


def _package_folder(real: str, packages: tuple[str, ...]) -> str:
    """The folder above *real* whose ``package.json`` names one of *packages* ("" when none within reach)."""
    folder = os.path.dirname(real)
    for _ in range(MAX_PARENTS):
        text = read_small_text(os.path.join(folder, "package.json"), MAX_PACKAGE_JSON)
        if text is not None:
            try:
                name = json.loads(text).get("name")
            except (ValueError, AttributeError):
                name = None
            if name in packages:
                return folder
        parent = os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    return ""


def believes(path: str, agent: str) -> bool:
    """*path* (resolved) is, or lies inside, one of *agent*'s recorded installs."""
    real = os.path.realpath(path) if path else ""
    return bool(real) and any(real == place or real.startswith(place.rstrip("/") + "/") for place in recorded().get(agent, ()))


def places() -> tuple[str, ...]:
    """Every recorded install of every agent (for the guarded hook-caller places)."""
    return tuple(dict.fromkeys(path for paths in recorded().values() for path in paths))


__all__ = ["INSTALLS_KEY", "believes", "discover", "places", "recorded", "to_record"]
