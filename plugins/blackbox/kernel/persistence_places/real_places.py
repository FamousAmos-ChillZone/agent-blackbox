"""The persistence places as the system resolves them: each place beside its real spelling.

Usage::

    with_real_spellings(["/etc/crontab"])   # ("/etc/crontab", "/private/etc/crontab") on macOS
"""

from __future__ import annotations

import os


def with_real_spellings(places: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """*places* and, beside each, the path the system resolves it to (``/etc/crontab`` is
    ``/private/etc/crontab`` on macOS): an agent may write either spelling."""
    out = []
    for place in places:
        out.append(place)
        if "*" not in place:
            out.append(os.path.realpath(place))
    return tuple(dict.fromkeys(out))


__all__ = ["with_real_spellings"]
