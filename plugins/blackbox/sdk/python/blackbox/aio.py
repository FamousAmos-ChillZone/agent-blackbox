"""``AsyncClient``: the same client, every call awaitable (design §2: sync and async have one shape).

Usage::

    bb = await blackbox.connect_async()
    verdict = await bb.check("bash", {"command": "ls"})
    page = await bb.findings.recent(limit=20)
    bb.scope                                  # plain attributes stay plain

WHY a wrapper and not a second client: one implementation of the connection rule, the proof and the
fail-open policy. Each call runs the synchronous client in a worker thread (``asyncio.to_thread``), so an
event loop never waits on the engine; namespaces are wrapped the same way, all the way down.
"""

from __future__ import annotations

import asyncio
import functools
from typing import Any

from . import client
from .namespaces import _Namespace

#: Attributes passed through as they are (values, not calls). ``idempotency_key`` is a context manager: its key is a
#: context variable, and ``asyncio.to_thread`` copies the context, so a change awaited inside carries it.
_PLAIN = frozenset({"home", "scope", "idempotency_key"})


class _Awaitable:
    """Wraps an object so its methods return coroutines and its namespaces are wrapped too. Any other attribute (a
    property's value: ``running``, ``options``, ``owner_unavailable``) is returned as it is. WHY only namespaces: a
    wrapped value is always truthy, so ``if bb.running`` read true with no engine at all."""

    PLAIN: frozenset[str] = _PLAIN

    def __init__(self, wrapped: Any):
        self._wrapped = wrapped

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._wrapped, name)
        if name in self.PLAIN or name.startswith("_"):
            return value
        if callable(value):
            @functools.wraps(value)
            async def call(*args: Any, **kwargs: Any) -> Any:
                return await asyncio.to_thread(value, *args, **kwargs)
            return call
        return _Awaitable(value) if isinstance(value, _Namespace) else value

    def __repr__(self) -> str:
        return f"<async {self._wrapped!r}>"


class AsyncAgent(_Awaitable):
    """An awaitable :class:`~agent.Agent`: ``await agent.check(...)``; ``guard`` and ``session`` stay as they
    are (the guard already awaits around ``async`` functions; a session reaches the worker threads,
    ``asyncio.to_thread`` copies the context)."""

    PLAIN = frozenset({"name", "label", "guard", "session", "on_unavailable", "ask_timeout"})


class AsyncClient(_Awaitable):
    """An awaitable :class:`~client.Client` or :class:`~client.AgentClient`."""

    def agent(self, name: str, **options: Any) -> AsyncAgent:
        """``bb.agent(name)``, awaitable (no I/O happens here, so it is not a coroutine)."""
        return AsyncAgent(self._wrapped.agent(name, **options))


async def connect_async(**kwargs: Any) -> AsyncClient:
    """:func:`client.connect` without blocking the event loop."""
    return AsyncClient(await asyncio.to_thread(functools.partial(client.connect, **kwargs)))


__all__ = ["AsyncAgent", "AsyncClient", "connect_async"]
