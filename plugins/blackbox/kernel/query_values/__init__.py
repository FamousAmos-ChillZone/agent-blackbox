"""Reading the values a caller wrote in a request's query (``?cursor=40``): never trusted, so a value that is not
what the parameter takes is refused with the parameter's name, never read as something else.

Usage::

    page_offset(query.get("cursor"))      # 0 when absent; the whole number of ASCII digits; BadQueryValue otherwise

    try:
        offset = page_offset(cursor)
    except BadQueryValue as bad:          # a ValueError naming the parameter it refused
        return answers.error(request, 400, "invalid_request", str(bad), param=bad.param)

WHY ASCII digits and not ``str.isdigit``: ``"²".isdigit()`` is True but ``int("²")`` raises, so a check by
``isdigit`` lets through a value its own ``int`` then fails on. WHY a ceiling: ``int`` refuses text past 4,300
digits, so a longer cursor is read as :data:`CEILING` (``kernel.whole_numbers``), past every page, and answered.
Standard library only, like the rest of the kernel.
"""

from __future__ import annotations

from typing import Optional

from ..whole_numbers import whole_number

#: The largest number a cursor is read as (a longer one is this): past every offset and sequence.
CEILING = 2 ** 63 - 1


class BadQueryValue(ValueError):
    """A query value the parameter does not take. ``param`` names the parameter (the error envelope's ``param``)."""

    def __init__(self, param: str, message: str) -> None:
        super().__init__(message)
        self.param = param


def page_offset(cursor: Optional[str], param: str = "cursor") -> int:
    """A page cursor as its whole number: 0 when *cursor* is None or "" (the first page), the number when it is ASCII
    digits (what a previous page answered). Raises :class:`BadQueryValue` naming *param* for anything else."""
    if not cursor:
        return 0
    found = whole_number(cursor, CEILING) if cursor.isascii() else None
    if found is None:
        raise BadQueryValue(param, f"{param} is a cursor a previous page answered (digits 0-9)")
    return found


__all__ = ["CEILING", "BadQueryValue", "page_offset"]
