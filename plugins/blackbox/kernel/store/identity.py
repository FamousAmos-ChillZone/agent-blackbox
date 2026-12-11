"""Where the node keeps its graph store, and which node and store a reading was taken on.

* :data:`STORE_FOLDER` — the folder under the node's home that holds its Oxigraph store.
"""

from __future__ import annotations

#: The folder the node keeps its graph store in (``$DKG_HOME/oxigraph-data``).
STORE_FOLDER = "oxigraph-data"

__all__ = ["STORE_FOLDER"]
