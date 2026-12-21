"""A developer's own agent (``bb.agent(name)``, design P7): the label ``custom:<name>`` its checks carry, bound to the
program that first used it (trust on first use, LES-PENDING-40aed5).

Usage::

    label = custom_agents.decide("custom:my-bot", scope=OWNER, program="/usr/bin/python3", signer="")
    label.agent       # "custom:my-bot": the agent the check is judged and recorded as ("" for none)
    label.refusal     # None, or (status, code, words) to answer instead

The rules (design §2, P7):

* a label is always ``custom:<name>`` (a lowercase name, at most 48): it can never name a catalogue agent and borrow
  its rules — anything else is refused 400;
* an AGENT caller (its process descends from an agent instance) is judged as that agent: the label is ignored, an
  agent can not register or speak as another agent;
* the OWNER (its ancestry read, P1) registers a name on its first use, binding it to the calling program (its path and signer). The same
  name from another program is refused 403 ``agent_not_trusted`` and recorded HIGH, until the person re-trusts it
  (:func:`forget`). A program that could not be named can not be bound (403 ``caller_unverified``);
* an UNIDENTIFIED caller may use a name already bound to its own program, and never registers one.

The bindings live in ``$BLACKBOX_HOME/custom-agents.json`` (at most :data:`MAX_AGENTS`), written whole by rename.
"""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .contract import AGENT, OWNER

PREFIX = "custom:"
#: The name a developer gives their agent, as the clients check it.
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
FILE = "custom-agents.json"
MAX_AGENTS, MAX_FILE_BYTES = 64, 64 * 1024
_lock = threading.Lock()


@dataclass(frozen=True)
class Label:
    """What to judge a check as (module doc)."""

    agent: str = ""
    refusal: Optional[tuple[int, str, str]] = None


def _path() -> Path:
    from ..kernel import constants
    return constants.blackbox_home() / FILE


def _read() -> dict[str, dict]:
    from ..kernel.bounded_files import read_small_text
    text = read_small_text(str(_path()), MAX_FILE_BYTES, nofollow=True)
    try:
        saved = json.loads(text) if text else {}
    except ValueError:
        return {}   # unreadable: nothing is bound, so nothing is trusted by it (a name must be registered again)
    return {name: row for name, row in saved.items() if isinstance(row, dict) and NAME.fullmatch(str(name))} \
        if isinstance(saved, dict) else {}


def _write(bound: dict[str, dict]) -> None:
    from ..kernel.bounded_files import atomic_write
    atomic_write(_path(), json.dumps(bound, sort_keys=True) + "\n", mode=0o600)


def _record_high(name: str, program: str) -> None:
    from .. import audit
    finding = {"identifier": "blackbox-custom-agent-other-program", "category": "escalation", "severity": "high",
               "title": f"Another program used the agent name custom:{name}", "tool_name": "blackbox-api",
               "confirmed": True, "source": "custom"}
    audit.record(event="sdk.custom_agent_other_program", findings=[finding],
                 detail={"name": name, "program": program[:512]})


def decide(label: Optional[str], *, scope: str, program: str, signer: str, agent: str = "",
           verified: bool = True) -> Label:
    """*verified*: the caller's process ancestry was read (P1: an owner whose ancestry is unread could be an agent's
    process, so it may use a name bound to its program but never registers one)."""
    if scope == AGENT:
        return Label(agent)
    if label is None:
        return Label("")
    name = label[len(PREFIX):] if label.startswith(PREFIX) else ""
    if not NAME.fullmatch(name):
        return Label(refusal=(400, "invalid_request", "an agent's label is custom:<name>, a lowercase name"))
    if not program:
        return Label(refusal=(403, "caller_unverified", "the calling program could not be named, so no name binds to it"))
    with _lock:
        bound = _read()
        row = bound.get(name)
        if row is None and scope == OWNER and verified and len(bound) < MAX_AGENTS:
            bound[name] = {"program": program, "signer": signer, "bound_at": time.time()}
            _write(bound)
            return Label(PREFIX + name)
    if row is not None and row.get("program") == program and row.get("signer", "") == signer:
        return Label(PREFIX + name)
    if row is not None:
        _record_high(name, program)
        return Label(refusal=(403, "agent_not_trusted", f"custom:{name} is bound to another program"))
    return Label(refusal=(403, "agent_not_trusted", f"custom:{name} is not registered (the owner's programs register a name)"))


def forget(name: str) -> bool:
    """The person re-trusts *name*: its binding is removed, and the next owner use binds it again."""
    with _lock:
        bound = _read()
        if bound.pop(name, None) is None:
            return False
        _write(bound)
        return True


__all__ = ["FILE", "MAX_AGENTS", "NAME", "PREFIX", "Label", "decide", "forget"]
