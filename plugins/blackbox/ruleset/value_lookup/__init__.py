"""``lookup_value(value)``: what the threat graph says about one exact value (the engine's ``threats.lookup``,
engine SDK I1).

Usage::

    answer = ruleset.lookup_value("evil.example")            # a domain, an address, a URL, a hash, a wallet…
    answer = ruleset.lookup_value("npm:left-pad@1.3.0")       # a package: ecosystem:name@version
    answer.found, answer.outcome, answer.identifier, answer.rule

The value is read as every IOC type it is well-formed as (``kernel.threat_ids``) — or as a package — and the
compiled ruleset is asked (``Ruleset.ioc_rules`` / ``dependency_rules``: the live lookup first, the compiled rules
after). ``outcome`` is ``hit``, ``clean`` or ``could-not-tell``: a lookup that could not tell is said so, never read
as clean (LES-PENDING-6de9d4). Exact values only: never a substring search (LES-186).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from ...kernel import threat_ids
from ..live import CLEAN, COULD_NOT_TELL, HIT

#: A package written ``ecosystem:name@version`` (a scoped npm name keeps its ``@scope/``).
PACKAGE = re.compile(r"^([a-z0-9_.-]+):(@?[^@\s]+)@([^@\s]+)$", re.IGNORECASE)
#: The longest value looked up.
MAX_VALUE_CHARS = 2048


@dataclass(frozen=True)
class ValueLookup:
    """What the graph says about one value: ``found``, the ``outcome``, the ``identifier`` matched and its ``rule``."""

    value: str
    found: bool = False
    outcome: str = CLEAN
    identifier: str = ""
    rule: Optional[Mapping[str, Any]] = None
    reason: str = ""


def _ioc_identifiers(value: str) -> list[str]:
    found = []
    for ioc_type in threat_ids.IOC_TYPES:
        canonical = threat_ids.normalize_ioc_value(ioc_type, value)
        if threat_ids.ioc_value_is_well_formed(ioc_type, canonical):
            found.append(threat_ids.ioc_identifier(ioc_type, value))
    return found


def lookup_value(value: str, *, config: Any = None) -> ValueLookup:
    """The graph's answer for *value* (module doc)."""
    from ... import ruleset   # the package entry's ruleset (compiled once, shared); read at call time
    text = str(value or "").strip()[:MAX_VALUE_CHARS]
    package = PACKAGE.match(text)
    identifiers = [] if package else _ioc_identifiers(text)
    if not package and not identifiers:
        return ValueLookup(text)
    rules = ruleset.get(config)
    if package:
        ecosystem, name, version = package.group(1).lower(), package.group(2), package.group(3)
        answer = rules.dependency_rules([(ecosystem, name, version)])
        keys = [threat_ids.dependency_key(ecosystem, name, version)]
    else:
        answer, keys = rules.ioc_rules(identifiers), identifiers
    for key in keys:
        if key in answer.rules:
            return ValueLookup(text, True, HIT, key, answer.rules[key])
    outcome = COULD_NOT_TELL if answer.outcome == COULD_NOT_TELL else CLEAN
    return ValueLookup(text, False, outcome, reason=getattr(answer, "reason", ""))


__all__ = ["MAX_VALUE_CHARS", "ValueLookup", "lookup_value"]
