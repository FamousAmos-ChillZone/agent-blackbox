"""Seatbelt profile language (SBPL) text primitives: a quoted path, and a glob or a folder name as a
Seatbelt regex. Pure; shared by the profile (:mod:`.profile`) and its internet-limit lines
(:mod:`.egress_profile`).

Usage::

    quote('/Users/a "b"')          # '"/Users/a \\"b\\""'
    glob_regex("/dir/*.pem")       # '#"^/dir/[^/]*\\.pem$"'
"""

from __future__ import annotations

import re


def quote(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def glob_body(glob: str) -> str:
    """*glob* as the body of a Seatbelt regex: ``*`` and ``?`` never cross a ``/``, quotes escaped."""
    body = "".join("[^/]*" if char == "*" else "[^/]" if char == "?" else re.escape(char) for char in glob)
    return body.replace('"', '\\"')


def glob_regex(glob: str) -> str:
    """``/dir/*.pem`` (or ``/plugins/*/blackbox-addon.json``: a wildcard in any part) as a Seatbelt regex."""
    return "#\"^" + glob_body(glob) + "$\""


def name_regex(name: str) -> str:
    """A folder name pattern (``*.photoslibrary``) as a Seatbelt regex matching that folder ANYWHERE
    and everything inside it (one whole path part)."""
    return "#\"/" + glob_body(name) + "(/|$)\""


__all__ = ["glob_body", "glob_regex", "name_regex", "quote"]
