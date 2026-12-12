"""Where the node's rule store and Blackbox's read front listen — the ONE definition every layer reads.

REVIEW: Engine Lead (kernel owner). Written with the read front (DEC-140); the sandbox network list,
the ``StoreClient`` endpoint check and the Linux firewall rule read THIS, never their own copy
(LES-137: one protection, several layers, one definition).

WHY (2026-12-03 store finding, E7 bypass 2026-12-12): the DKG node runs its store (Oxigraph
``serve``, or Blazegraph) on a loopback port that takes SPARQL updates with no authentication, and
no text check sees a compiled program or another local user writing to it. Blackbox itself only
ever READS the store. So:

* the **store ports** are the node's alone: the agent sandbox denies them, and on a Linux root
  install the firewall lets only the node's user reach them (hand-offs, see :data:`HANDOFFS`);
* the **read front** (``sync.read_front``) is a query-only relay on its own loopback port: every
  Blackbox reader asks it, so closing the store ports takes nothing from the hot path.

The front is "in service" only once the installer (or ``read_front.enable``) has written its record
(:data:`READ_FRONT_RECORD` in Blackbox's home). Until then readers keep asking the store the node
reports, exactly as before — a machine whose installer does not start the front yet is not left
with no lookups. Once in service there is NO fallback to the store: a front that is down is a
lookup that could not tell (fail-open, with the health alarm), never a quiet return to the port
the sandbox closes.

Usage::

    from ..kernel import store
    url = store.reader_url(node_status)        # what a Blackbox reader asks
    ends = store.store_endpoints()             # ends.store_ports: deny / node only; ends.front_port: allow
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Optional

from .. import constants
from ..bounded_files import atomic_write, read_small_text
from .client import loopback_store_url
from .node_config import configured_ports

#: The front's record, in Blackbox's home: ``{"port": N}``. Present = the front is in service.
READ_FRONT_RECORD = "store-read-front.json"
#: The front's port when the installer names none: just above the installer's store port range
#: (7879-7978, ``BLACKBOX_OXIGRAPH_*_PORT``), so the two never meet.
DEFAULT_READ_FRONT_PORT = 7980
#: The one path the front answers.
QUERY_PATH = "/query"
_LOOPBACK = "127.0.0.1"
_MAX_RECORD_BYTES = 4096

#: What other owners build on this definition (routed by the Project Manager).
HANDOFFS = (
    "Engine Lead: the agent sandbox's network list denies store_endpoints().store_ports and allows "
    "store_endpoints().front_port (today it must leave the store port open for the hot path).",
    "Engine Lead: StoreClient keeps accepting any loopback URL; consider refusing a store port as a "
    "reader endpoint once the front is in service everywhere.",
    "Linux Engineer: on a root install, an nftables rule lets only the node's uid reach "
    "store_endpoints().store_ports (reject with tcp reset, LES-156); the front runs as the node's uid.",
    "Installers (Linux, macOS, Windows): register the front as a service beside the node, under the "
    "node's user, and write its record with read_front.enable(port).",
)


@dataclass(frozen=True)
class StoreEndpoints:
    """``store_ports`` — the loopback ports of the node's writable store (only the node may reach
    them); ``front_port`` — the read front's port while it is in service, else None."""

    store_ports: tuple[int, ...]
    front_port: Optional[int]

    @property
    def front_url(self) -> str:
        """The front's query endpoint, "" when it is not in service."""
        return front_url(self.front_port) if self.front_port else ""


def front_url(port: int) -> str:
    """The query endpoint of a front listening on *port*."""
    return f"http://{_LOOPBACK}:{int(port)}{QUERY_PATH}"


def read_front_port() -> Optional[int]:
    """The front's port from its record, or None when the front is not in service (no record, or
    one that names no valid port)."""
    text = read_small_text(str(constants.blackbox_home() / READ_FRONT_RECORD), _MAX_RECORD_BYTES)
    try:
        port = int((json.loads(text or "{}") or {}).get("port") or 0)
    except (ValueError, TypeError, AttributeError):
        return None
    return port if 0 < port < 65536 and port not in configured_ports() else None


def write_read_front_record(port: int) -> None:
    """Put the front in service on *port* (the installer's step). Refuses a store port: a front on
    the store's own port would make every reader a writer's neighbour again."""
    if not 0 < int(port) < 65536 or int(port) in configured_ports():
        raise ValueError(f"not a port the read front may take: {port}")
    atomic_write(constants.blackbox_home() / READ_FRONT_RECORD, json.dumps({"port": int(port)}))


def store_endpoints() -> StoreEndpoints:
    """Both sides at once, for the layers that enforce the boundary."""
    return StoreEndpoints(configured_ports(), read_front_port())


def reader_url(node_status: dict[str, Any]) -> str:
    """The endpoint a Blackbox reader asks: the front's while it is in service, else the loopback
    store the node reports (``""`` when there is none)."""
    port = read_front_port()
    return front_url(port) if port else loopback_store_url(node_status)


def explain_failure(url: str, reason: str) -> str:
    """*reason* for a read of *url* that could not tell, naming the front when it was the front
    that did not answer — so the health alarm says what to look at."""
    port = read_front_port()
    if port and url == front_url(port) and reason.startswith(("transport", "timeout", "http 502")):
        return f"the store's read front on port {port} did not answer ({reason})"
    return reason
