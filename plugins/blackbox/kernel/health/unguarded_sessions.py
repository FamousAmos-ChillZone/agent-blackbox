"""Health's word on a Hermes session that runs without Blackbox (``agent_hooks.hermes_load.still_running``).

Usage::

    alarms((4242,))   # [("security", "Hermes is running without Blackbox (process 4242): …", "close that Hermes …")]
    alarms(())        # []
"""

from __future__ import annotations


def alarms(pids: tuple[int, ...]) -> list[tuple[str, str, str]]:
    """``(class, message, what to do)`` for the Hermes processes *pids*; [] when there are none."""
    if not pids:
        return []
    named = ", ".join(str(pid) for pid in pids)
    return [("security", f"Hermes is running without Blackbox (process {named}): nothing that session does is checked or recorded",
             "close that Hermes and start it again")]
