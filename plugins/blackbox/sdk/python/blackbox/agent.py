"""``bb.agent(name)``: protect your own agent or bot with the same judgement every coding agent gets.

Usage::

    bb = blackbox.connect(as_agent=True)
    agent = bb.agent("my-trading-bot")               # fail-open; on_unavailable="block" fails closed

    @agent.guard(tool="bash")                         # every call is checked before it runs
    def run_shell(command: str) -> str: ...

    verdict = agent.check("http", {"url": url})       # or ask yourself
    with agent.session("daily-rebalance"):            # groups its actions in the trail
        run_shell("make rebalance")

The guard runs the call on allow and flag, refuses it with :class:`errors.Blocked` on block, and on ask
waits up to ``ask_timeout`` seconds for the person (no answer is no; ``0``: never wait). It works on plain
and ``async`` functions. COOPERATIVE, NOT A BOUNDARY (S3): it guards what goes through it; Blackbox's hooks
and sandbox guard the rest.

Each check carries the label ``custom:<name>``: a developer's agent can never name a catalogue agent (and
borrow its rules). The engine binds the label to the calling program on first use (design P7, server side).
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import functools
import inspect
import re
import threading
import time
from typing import Any, Callable, Iterator, Mapping, Optional, TypeVar

from . import errors
from .models import Verdict

#: A plain lowercase name: letters, digits and dashes, at most 48, starting with a letter or digit.
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
PREFIX = "custom:"
#: How often a guard asks whether the person answered an ask.
POLL_SECONDS = 0.5
Function = TypeVar("Function", bound=Callable[..., Any])

_session: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("blackbox_agent_session", default=None)


def _plain_value(value: object) -> object:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)):
        return [_plain_value(item) for item in value]
    if isinstance(value, Mapping):
        return {str(key): _plain_value(item) for key, item in value.items()}
    return repr(value)


class Agent:
    """One of your own agents, as Blackbox sees it. Build it with ``bb.agent(name)``."""

    def __init__(self, client, name: str, *, on_unavailable: str = "allow", ask_timeout: float = 0.0):
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError("an agent's name is lowercase letters, digits and dashes (at most 48), e.g. 'my-bot'")
        if on_unavailable not in ("allow", "block"):
            raise ValueError("on_unavailable is 'allow' or 'block'")
        self._client, self.name, self.label = client, name, PREFIX + name
        self.on_unavailable, self.ask_timeout = on_unavailable, float(ask_timeout)

    def __repr__(self) -> str:
        return f"<blackbox.Agent {self.label}>"

    def check(self, tool: str, args: Optional[Mapping[str, object]] = None, *, cwd: str = "",
              timeout: Optional[float] = None) -> Verdict:
        """Blackbox's verdict on one action of this agent (``AgentClient.check``'s fail-open policy)."""
        return self._client.check(tool, args, cwd=cwd, timeout=timeout, on_unavailable=self.on_unavailable,
                                  agent=self.label, session=_session.get())

    @contextlib.contextmanager
    def session(self, name: str) -> Iterator[None]:
        """Every check inside the block carries *name* (it groups them in the audit trail)."""
        token = _session.set(str(name))
        try:
            yield
        finally:
            _session.reset(token)

    def guard(self, function: Optional[Function] = None, *, tool: Optional[str] = None):
        """Check every call of *function* before it runs (a decorator, with or without ``tool=``)."""
        def wrap(target: Function) -> Function:
            name, signature = tool or target.__name__, inspect.signature(target)

            def judged(args: tuple, kwargs: dict) -> None:
                bound = signature.bind(*args, **kwargs)
                self._admit(self.check(name, {key: _plain_value(value) for key, value in bound.arguments.items()}))

            if inspect.iscoroutinefunction(target):
                @functools.wraps(target)
                async def guarded_async(*args: Any, **kwargs: Any) -> Any:
                    await asyncio.to_thread(judged, args, kwargs)
                    return await target(*args, **kwargs)
                return guarded_async  # type: ignore[return-value]

            @functools.wraps(target)
            def guarded(*args: Any, **kwargs: Any) -> Any:
                judged(args, kwargs)
                return target(*args, **kwargs)
            return guarded  # type: ignore[return-value]

        return wrap(function) if function is not None else wrap

    def _admit(self, verdict: Verdict) -> None:
        """Return when the call may run; raise :class:`errors.Blocked` when it may not."""
        if verdict.decision in ("allow", "flag"):
            return
        if verdict.decision == "ask" and verdict.ask_id and self._answered_yes(verdict.ask_id):
            return
        raise errors.Blocked(verdict.message or verdict.reason or "Blackbox refused this call", verdict=verdict,
                             base_url=getattr(self._client, "_engine_url", ""))

    def _answered_yes(self, ask_id: str) -> bool:
        """Wait up to ``ask_timeout`` for the person's answer to *ask_id*; only "allowed" is yes."""
        deadline, pause = time.monotonic() + self.ask_timeout, threading.Event()
        while True:
            state = next((ask.state for ask in self._client.permissions.requests().items if ask.id == ask_id), "")
            if state in ("allowed", "denied", "expired") or time.monotonic() >= deadline:
                return state == "allowed"
            pause.wait(POLL_SECONDS)


__all__ = ["NAME", "PREFIX", "Agent"]
