"""The engine SDK's engine side: the ``Engine`` front, its public records and the v1 contract.

Usage::

    from plugins.blackbox import engine
    front = engine.Engine(home=..., port=bound_port)
    front.check(engine.models.CheckRequest(tool="bash", args={"command": "ls"}), agent="openclaw")
    engine.contract.ROUTES

Not to be confused with ``kernel.engine_link``, which names the plugin copy an agent home runs through
a stable link. This package is the front of the engine for applications (engine SDK design, DEC-262):
the records every ``/api/v1`` answer holds, the table of routes, and the :class:`Engine` that serves them
over the existing packages (Pattern: Facade, ``facade``). The dashboard mounts the v1 routes on it (P4).

Nothing on the hot path imports this package: guard and agent_hooks never do (ARCHITECTURE.md).
"""

from __future__ import annotations

from . import activity, asks, configuration, contract, conversation, custom_agents, errors, findings, history, instances, models, overview, protection_settings, threat_rules
from .facade import API, Engine, Page
from .wiring import HealthNotServed, Wiring
from .proof import bearer_token, sign_proof

__all__ = ["API", "Engine", "HealthNotServed", "Page", "Wiring", "activity", "asks", "bearer_token", "configuration", "contract", "conversation", "custom_agents", "errors", "findings", "history", "instances", "models", "overview", "protection_settings", "sign_proof", "threat_rules"]
