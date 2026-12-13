"""Each sandboxed agent's own port on the helper's internet proxy (DEC-142, DEC-157).

An agent whose ``internet`` permission is blocked reaches the internet only through one port on
127.0.0.1, its own: the root helper serves a proxy there with that agent's rules. The ports come
from one named range the helper holds whole from its start (so no other program can take a port
before an agent needs it); each agent keeps the port it was first given, stored in Blackbox's own
sandbox folder, so a changed agent list never moves a running agent onto another agent's rules.

Usage::

    egress_ports.port_for("codex")      # 47800 the first time and every time after; 0 when full
    egress_ports.assigned()             # {"codex": 47800, ...}
"""

from __future__ import annotations

import json
from pathlib import Path

from .....kernel import constants
from .....kernel.bounded_files import atomic_write, read_small_text

#: The first port of the range, and how many ports it holds. The macOS helper binds exactly this
#: range (helper/src/platform/macos/egress_ports.rs FIRST_PORT / PORT_COUNT): change both together.
FIRST_PORT = 47800
PORT_COUNT = 64
#: The most bytes the store may hold (64 short names and numbers fit many times over).
MAX_STORE_BYTES = 16 * 1024


def _store() -> Path:
    return constants.blackbox_home() / "sandbox" / "egress-ports.json"


def in_range(port: object) -> bool:
    """True when *port* is one of the range's ports (an int, not a bool)."""
    return isinstance(port, int) and not isinstance(port, bool) and FIRST_PORT <= port < FIRST_PORT + PORT_COUNT


def assigned() -> dict[str, int]:
    """Every agent's stored port. An entry that is not an agent name with a port of the range is
    dropped (read entry by entry: one bad entry never empties the store); a second agent on a port
    already taken loses it."""
    try:
        raw = json.loads(read_small_text(str(_store()), MAX_STORE_BYTES) or "{}")
    except ValueError:
        raw = {}
    kept: dict[str, int] = {}
    for agent, port in (raw.items() if isinstance(raw, dict) else ()):
        if isinstance(agent, str) and agent and in_range(port) and port not in kept.values():
            kept[agent] = port
    return kept


def port_for(agent: str) -> int:
    """*agent*'s port: the stored one, else the lowest free port of the range, stored now; 0 when
    every port is taken (the agent then runs without the limit, as with no helper)."""
    ports = assigned()
    if agent in ports:
        return ports[agent]
    free = next((port for port in range(FIRST_PORT, FIRST_PORT + PORT_COUNT) if port not in ports.values()), 0)
    if free:
        ports[agent] = free
        atomic_write(_store(), json.dumps(ports, sort_keys=True), mode=0o600)
    return free


__all__ = ["FIRST_PORT", "PORT_COUNT", "assigned", "in_range", "port_for"]
