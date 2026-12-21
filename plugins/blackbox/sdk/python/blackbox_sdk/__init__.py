"""The Blackbox engine client for Python: the standard way an application uses the local Blackbox engine.

Usage::

    import blackbox_sdk
    bb = blackbox_sdk.connect()
    print(bb.health().state)

Standard library only, and it imports nothing of the Blackbox plugin: it installs on its own and talks
to the engine over ``/api/v1`` on 127.0.0.1. The connection rule (how the engine is found, proven and
shown a credential) is in :mod:`blackbox_sdk.client`; every error is in :mod:`blackbox_sdk.errors`.
The design is the engine SDK design (DEC-262, DEC-271).
"""

from __future__ import annotations

from . import errors, models
from .client import API, MIN_ENGINE_VERSION, Client, connect
from .models import Health

__version__ = "0.1.0"

__all__ = ["API", "MIN_ENGINE_VERSION", "Client", "Health", "__version__", "connect", "errors", "models"]
