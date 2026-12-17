"""The person's own command files the installer moved aside, and how ``blackbox uninstall`` gives them back.

An install publishes ``hermes`` and ``hermes-acp`` in ``~/.local/bin``. A launcher already there whose
program was gone is moved beside itself first (``hermes.before-blackbox``, KI-714) and listed in the
install manifest (``set-aside <command> <kept as>``). With the Hermes host removed the place is free
again, so the file goes back under its own name. Wherever it can not go back it is named, never deleted.

Usage::

    files = read_entry(parts, safe)          # from install_manifest.read
    put_back(files, report)                  # after the host was removed
    kept_lines(files)                        # the host stays: where each one is
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, NamedTuple, Optional

#: The manifest's word for these entries.
KIND = "set-aside"


class SetAside(NamedTuple):
    """One file: the *command* it was, and the name it is *kept* under beside it."""

    command: Path
    kept: Path


def read_entry(parts: list[str], safe: Callable[[str], Optional[Path]]) -> Optional[SetAside]:
    """The manifest line *parts* as a :class:`SetAside`; None unless both paths pass *safe* and the
    second is a name in the same folder that starts with the first."""
    if len(parts) != 3 or parts[0] != KIND:
        return None
    command, kept = safe(parts[1]), safe(parts[2])
    if command is None or kept is None or kept.parent != command.parent or not kept.name.startswith(command.name + "."):
        return None
    return SetAside(command, kept)


def put_back(files: tuple[SetAside, ...], report: list[str]) -> None:
    """Each kept file back under its own name when nothing is there now; otherwise named. Of several
    kept for one command the first is the person's own, so it is the one that goes back."""
    for item in files:
        if not os.path.lexists(item.kept):
            continue
        if os.path.lexists(item.command):
            report.append(f"kept {item.kept}: your earlier {item.command.name} command, moved aside by the install")
            continue
        try:
            os.rename(item.kept, item.command)
        except OSError as error:
            report.append(f"kept {item.kept}: your earlier {item.command.name} command could not be put back ({error.strerror})")
            continue
        report.append(f"put your earlier {item.command} back")


def kept_lines(files: tuple[SetAside, ...]) -> list[str]:
    """Where each kept file is, for an uninstall that leaves the Hermes host."""
    return [f"Your earlier {item.command.name} command, which the install moved aside, is {item.kept}."
            for item in files if os.path.lexists(item.kept)]


__all__ = ["KIND", "SetAside", "kept_lines", "put_back", "read_entry"]
