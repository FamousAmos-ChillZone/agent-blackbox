"""The node's store listens only on a port no web browser will open (see :mod:`.port`).

Usage::

    from . import store_port
    env["NODE_OPTIONS"] = store_port.prepare(cfg.dkg_home, env.get("NODE_OPTIONS", ""))   # before the node starts
    store_port.is_closed(cfg.dkg_home)                                                   # True: no page can reach it
"""

from .port import PRELOAD_NAME, StorePortError, is_closed, preloaded, prepare

__all__ = ["PRELOAD_NAME", "StorePortError", "is_closed", "preloaded", "prepare"]
