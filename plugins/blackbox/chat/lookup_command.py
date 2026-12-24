"""``blackbox lookup <value>``: what the threat graph says about one value (a package, a domain, an address).

WHY a command: the local rule map (``ruleset.json``) is closed to agents (``kernel.protected_defaults.CLOSED_RECORDS``),
and Blackbox's own assistant looked values up there. It now asks the engine's threat lookup (``threats.lookup``,
through the bundled SDK, ``kernel.bundled_sdk``): a program without the owner key is an agent's client, and the engine
rate-limits an agent's lookups, so a value is answered one at a time and the map is never read whole.

Usage::

    blackbox lookup evil.example     # "evil.example: LISTED in the verified graph — ioc, high: C2 server"

Exit codes, for a script to branch on: 0 not listed, 1 LISTED, 3 could not tell (no engine, a graph it could not ask:
never "not listed"), 4 too many lookups for now (the engine's limit for an agent).
"""

from __future__ import annotations

import argparse
from typing import Any

#: Exit codes: not listed, LISTED, could not tell (never "not listed"), and too many lookups for now.
NOT_LISTED, LISTED, COULD_NOT_TELL, TOO_MANY = 0, 1, 3, 4


def add_lookup_parser(sub: Any) -> None:
    parser = sub.add_parser("lookup", help="What the threat graph says about one value (a package, domain or address)")
    parser.add_argument("value", help="One exact value: a package name, a domain, an IP address")
    parser.set_defaults(func=cmd_lookup)


def rules_from_engine(engine: Any = None) -> str:
    """The rules as the engine tells them (``threats.status``) — *engine* the owner's client when the caller has one,
    else an agent's — for ``status`` where the rule map may not be read; "could not tell" without an answer, never 0."""
    from ..kernel import bundled_sdk
    sdk = bundled_sdk.client()
    try:
        client = engine if engine is not None else sdk.connect()
        if engine is None and not client.running:
            return "could not tell (this program may not read the rule map, and Blackbox's engine is not running)"
        rules = client.threats.status()
    except sdk.errors.BlackboxError as failed:
        return f"could not tell (this program may not read the rule map, and the engine did not answer: {failed.message})"
    return f"{rules.verified_rules:,} verified and {rules.community_rules:,} community rules (the engine's)"


def cmd_lookup(args: argparse.Namespace) -> int:
    from ..kernel import bundled_sdk
    sdk = bundled_sdk.client()
    value = str(args.value)
    try:
        engine = sdk.connect()
        if not engine.running:
            print(f"{value}: could not tell — Blackbox's engine is not running")
            return COULD_NOT_TELL
        match = engine.threats.lookup(value)
    except sdk.errors.RateLimited as busy:
        print(f"{value}: could not tell yet — {busy.message}")
        return TOO_MANY
    except sdk.errors.BlackboxError as failed:
        print(f"{value}: could not tell — {failed.message}")
        return COULD_NOT_TELL
    if not match.found:
        print(f"{value}: not listed in the threat graph")
        return NOT_LISTED
    print(f"{value}: LISTED in the {match.tier or 'threat'} graph — {match.category or 'unknown kind'}, "
          f"{match.severity or 'unknown severity'}" + (f": {match.title}" if match.title else ""))
    return LISTED


__all__ = ["COULD_NOT_TELL", "LISTED", "NOT_LISTED", "TOO_MANY", "add_lookup_parser", "cmd_lookup", "rules_from_engine"]
