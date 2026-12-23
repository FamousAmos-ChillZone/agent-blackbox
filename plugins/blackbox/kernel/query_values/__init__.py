"""Reading the values a caller wrote in a request's query (``?cursor=40``): never trusted, so a value that is not
what the parameter takes is refused with the parameter's name, never read as something else.

Usage::

    page_offset(query.get("cursor"))      # 0 when absent; the whole number of ASCII digits; BadQueryValue otherwise

    try:
        offset = page_offset(cursor)
    except BadQueryValue as bad:          # a ValueError naming the parameter it refused
        return answers.error(request, 400, "invalid_request", str(bad), param=bad.param)

WHY ASCII digits and not ``str.isdigit``: ``"²".isdigit()`` is True but ``int("²")`` raises, so a check by
``isdigit`` lets through a value its own ``int`` then fails on. Standard library only, like the rest of the kernel.
"""

from __future__ import annotations

from typing import Optional

_DIGITS = frozenset("0123456789")


class BadQueryValue(ValueError):
    """A query value the parameter does not take. ``param`` names the parameter (the error envelope's ``param``)."""

    def __init__(self, param: str, message: str) -> None:
        super().__init__(message)
        self.param = param


def _ascii_whole(text: str) -> bool:
    return bool(text) and set(text) <= _DIGITS


def page_offset(cursor: Optional[str], param: str = "cursor") -> int:
    """A page cursor as its whole number: 0 when *cursor* is None or "" (the first page), the number when it is ASCII
    digits (what a previous page answered). Raises :class:`BadQueryValue` naming *param* for anything else."""
    if not cursor:
        return 0
    if not _ascii_whole(cursor):
        raise BadQueryValue(param, f"{param} is a cursor a previous page answered (digits 0-9)")
    return int(cursor)


__all__ = ["BadQueryValue", "page_offset"]
