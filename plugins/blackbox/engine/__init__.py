"""The engine SDK's engine side: the public records (``models``) and the v1 contract (``contract``).

Usage::

    from plugins.blackbox import engine
    engine.models.Verdict(decision="allow")
    engine.contract.ROUTES

Not to be confused with ``kernel.engine_link``, which names the plugin copy an agent home runs through
a stable link. This package is the front of the engine for applications (engine SDK design, DEC-262):
the records every ``/api/v1`` answer holds and the table of routes. The ``Engine`` object that serves
them over the existing packages comes with part P3. Pattern: Facade (P3); here, plain data.

Nothing on the hot path imports this package: guard and agent_hooks never do (ARCHITECTURE.md).
"""

from __future__ import annotations

from . import contract, models

__all__ = ["contract", "models"]
