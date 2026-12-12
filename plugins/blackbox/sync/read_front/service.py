"""The read front as a service: put it in service, find the store, run it (DEC-140).

Usage::

    enable(7980)                    # the installer, once: every Blackbox reader asks the front from now on
    serve(cfg, stopping)            # the service process; blocks until *stopping* is set
"""

from __future__ import annotations

import threading
from typing import Optional

from ...kernel import store
from ...kernel.config import BlackboxConfig
from ...kernel.dkg_client import DkgClient, DkgError
from .server import ReadFront

#: How long the front waits for the node's status when it looks for the store.
STATUS_TIMEOUT_SECONDS = 5.0


def enable(port: int = store.DEFAULT_READ_FRONT_PORT) -> int:
    """Put the front in service on *port*: from now on every Blackbox reader asks it. Returns the
    port. Raises ``ValueError`` for a port the front may not take (a store port)."""
    store.write_read_front_record(port)
    return int(port)


def store_query_url(cfg: BlackboxConfig) -> str:
    """The loopback store URL the node reports for *cfg*'s node, "" when it cannot say."""
    try:
        return store.loopback_store_url(DkgClient.for_config(cfg).status(timeout=STATUS_TIMEOUT_SECONDS))
    except DkgError:
        return ""


def serve(cfg: BlackboxConfig, stopping: threading.Event, port: Optional[int] = None) -> None:
    """Run the front for *cfg*'s node on *port* (default: the port in service, else the default
    port) until *stopping* is set."""
    port = port or store.read_front_port() or store.DEFAULT_READ_FRONT_PORT
    ReadFront(port, upstream=lambda: store_query_url(cfg), identity=lambda: store.node_identity(cfg.dkg_home)).run(stopping)
