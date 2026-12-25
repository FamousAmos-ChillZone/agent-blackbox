"""Blackbox's words for the coding agents found on this machine that it does not protect yet: ONE definition, said by
``blackbox status`` and in the last lines of every install (the decision recorded with LES-067 / KI-429).

WHY said, and said loudly: an install with no terminal to ask on protects no other agent without the person's yes
(the host catalogue's rule, LES-067: no crossing a boundary the person did not name). That default stays; what was
wrong is that it was silent, so a person who ran a security installer could believe Claude Code was protected.

Usage::

    for line in not_protected.notice(["Claude Code", "Codex"]):   # [] when the list is empty
        print(line)
"""

from __future__ import annotations

from typing import Sequence

#: The command that protects them now and every agent added later (``auto_attach``; the dashboard's sweep then puts
#: Blackbox's hooks in each coding agent, at the latest at its next full sweep, every 5 minutes).
PROTECT_COMMAND = "blackbox attach --all --auto"
HEADLINE = "These agents are NOT protected by Blackbox yet: {names}."


def notice(names: Sequence[str]) -> list[str]:
    """The lines that name each agent in *names* (found here, not protected) and how to protect them; [] for none."""
    if not names:
        return []
    return [f"  !! {HEADLINE.format(names=', '.join(names))}",
            f"     Protect them, and every agent you add later:  {PROTECT_COMMAND}",
            "     (the dashboard then puts Blackbox's hooks in each one within 5 minutes)"]


__all__ = ["HEADLINE", "PROTECT_COMMAND", "notice"]
