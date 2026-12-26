"""The DKG node this machine already has, so ``blackbox setup`` uses it and never starts a second one (BB-249).

Where the node is has ONE source: the ``dkg_home`` and ``dkg_url`` the installer recorded in Blackbox's saved
settings (``kernel.config``). The one-line installer keeps the node in its checkout, setup keeps it in Blackbox's
home; the installer script works from the folder that HOLDS ``.dkg``, so that folder is what this answers.

Usage::

    node = installed_node.find()        # None: no node of Blackbox's is installed
    node.root, node.home, node.port     # ~/agent-blackbox, ~/agent-blackbox/.dkg, 9320

:class:`NodeUnclear` is raised, with what to tell the person, when it can not be told whether there is one: setup
then stops before it changes anything, because the other answer would start a second node.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional
from urllib.parse import urlsplit

from ..kernel import config, constants, yaml_files

#: The node folder's name under the folder the installer works from.
NODE_FOLDER = ".dkg"
#: The installer writes this into a node it sets up (``sync/process_limits``; ``uninstall`` reads it too).
OUR_MARKER = "blackbox-process-limits.json"
#: Any one of these in a folder makes it a node's (the installer's ``blackbox_has_dkg_state``).
_STATE_FILES = ("config.json", "auth.token")
_LOOPBACK = ("127.0.0.1", "localhost", "::1")


class NodeUnclear(Exception):
    """It can not be told whether Blackbox's node is installed; the text is for the person."""


@dataclass(frozen=True)
class InstalledNode:
    """Blackbox's node on this machine: the folder that holds its ``.dkg``, and its recorded port (None: not recorded)."""

    root: Path
    port: Optional[int]

    @property
    def home(self) -> Path:
        return self.root / NODE_FOLDER


def default_root() -> Path:
    """Where setup puts the node on a machine that has none."""
    return constants.blackbox_home() / "node"


def find() -> Optional[InstalledNode]:
    """The node the saved settings name, when it is there and Blackbox set it up.

    WHY the file is read plainly: Hermes's own loader writes a ``backups`` folder beside a damaged one, and
    nothing may change before setup knows it can go on."""
    settings = constants.hermes_root() / "config.yaml"
    try:
        entry = yaml_files.blackbox_entry(yaml_files.load_for_edit(settings))
    except (yaml_files.UnreadableYaml, OSError) as exc:
        raise NodeUnclear(f"{settings} can not be read, so it can not be told where Blackbox's DKG node is. "
                          "Nothing was changed. Repair the file, then run setup again.") from exc
    home = config.dkg_home(entry)
    if not _any_there(home, _STATE_FILES) or _is_left_behind(home):
        return None
    if home.name == NODE_FOLDER and _is_ours(home, entry):
        return InstalledNode(root=home.parent, port=_port(entry))
    if _same(home, constants.blackbox_home() / "dkg"):
        return None   # the first releases' place: the installer moves it to the new one itself
    raise NodeUnclear(f"Blackbox's settings name a DKG node that Blackbox did not set up: {home}. Setup will not start a "
                      "second one beside it. To have Blackbox set up its own, remove dkg_home and dkg_url from "
                      f"plugins.entries.blackbox in {settings}, then run setup again.")


def _any_there(folder: Path, names: tuple[str, ...]) -> bool:
    for name in names:
        try:
            (folder / name).stat()
            return True
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            raise NodeUnclear(f"Blackbox's DKG node at {folder} could not be looked at: {exc.strerror}.") from exc
    return False


def _is_ours(home: Path, entry: Mapping[str, object]) -> bool:
    """The installer's marker, or the node program recorded beside it (a node from before the marker)."""
    program = str(entry.get("dkg_bin") or "").strip()
    beside = home.parent / "dkg" / "node_modules" / ".bin"
    return _any_there(home, (OUR_MARKER,)) or (bool(program) and _same(Path(program).expanduser().parent, beside))


def _is_left_behind(home: Path) -> bool:
    """Whether *home* is in the checkout the installer is moving Blackbox out of. WHY: the move copies the node to
    :func:`default_root` first and, across disks, keeps the old folder, which the settings still name; that
    checkout is retired once setup is done."""
    try:
        moving = (constants.blackbox_home() / "moving-from").read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return False
    return bool(moving) and bool(moving[0]) and _same(home.parent, Path(moving[0]))


def _port(entry: Mapping[str, object]) -> Optional[int]:
    try:
        url = urlsplit(str(entry.get("dkg_url") or ""))
        return url.port if url.hostname in _LOOPBACK else None
    except ValueError:   # not a port number
        return None


def _same(one: Path, other: Path) -> bool:
    return os.path.realpath(one) == os.path.realpath(other)
