"""Which of the graph's rules cover a package at a version, and which of them judges it: the ONE definition the hook's
install check, its lockfile check and the threat lookup read (LES-137).

Several rules can cover one install: the version's own (in any spelling), the whole package's (``@*``), and each
listed version an npm range could install. One finding is made of them, the strongest rule first, never merely the
closest. Which of them blocks depends on the person's settings, so the hook is handed every one of them (:func:`judged`)
and lets one that blocks stand for the install: a rule that only flags must not hide it.

Usage::

    asked = package_rules.candidates("npm", "foo", "1.0.0")          # what to ask the ruleset for
    keys = package_rules.covering(rules, "npm", "foo", "1.0.0")      # its answer's keys, the one that judges first
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from .. import threat_ids   # its own package, still loading here: read at call time only
from ..constants import KIND_VULNERABILITY

#: The kinds that never block while their permission has its default (``guard.hooks._would_block``).
FLAGGING_KINDS = frozenset({KIND_VULNERABILITY, "flag-only", "historical"})
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def candidates(ecosystem: str, name: str, version: str) -> list[tuple[str, str, str]]:
    """What to ask a ruleset for: the version in every spelling of the release (PyPI: 1 == 1.0 == 1.0.0), the given one
    first, then the whole package. With no *version*, the whole package alone."""
    exact = threat_ids.version_spellings(ecosystem, version) if version else []
    return [(ecosystem, name, spelling) for spelling in (*exact, "*")]


def affects(rule: Mapping[str, Any], ecosystem: str, version: str) -> bool:
    """Whether *rule* covers *version*: one that lists the versions it affects (``affectedVersions``, a bb package
    record's) covers only those, in every spelling, and a range that could install one. Every other rule, and an
    install with no version (the protective reading), is covered."""
    listed = rule.get("affectedVersions")
    return (not listed or not version or any(spelling in listed for spelling in threat_ids.version_spellings(ecosystem, version))
            or any(threat_ids.versions.admits(ecosystem, version, one) for one in listed))


def is_verified(rule: Mapping[str, Any]) -> bool:
    """Whether *rule* is the verified graph's, so it may block. An UNTAGGED rule is (rules built before tier tagging
    were always verified); a tag this build does not know is not (fail closed on trust, LES-011)."""
    return str(rule.get("source") or "public").strip().lower() == "public"


def precedence(key: str, rule: Mapping[str, Any]) -> tuple[bool, bool, int, bool]:
    """The sort key that puts the rule that judges first: verified before community, a kind that blocks before one that
    only flags, the graver severity, then the version's own rule before the whole package's."""
    return (not is_verified(rule), rule.get("kind") in FLAGGING_KINDS,
            _SEVERITY_ORDER.get(str(rule.get("severity", "high")).lower(), len(_SEVERITY_ORDER)), key.endswith("@*"))


def covering(rules: Mapping[str, Mapping[str, Any]], ecosystem: str, name: str, version: str) -> list[str]:
    """The keys among *rules* (``dependency_key`` → rule) that cover *name* at *version* (exact, an npm range, or ""),
    the one that judges it first; the given spelling first among equals."""
    keys = [threat_ids.dependency_key(*candidate) for candidate in candidates(ecosystem, name, version)]
    if ranges := threat_ids.version_ranges([(ecosystem, name, version)]):
        keys += sorted(key for key in rules if threat_ids.in_version_range(key, ranges))
    return sorted((key for key in dict.fromkeys(keys) if key in rules and affects(rules[key], ecosystem, version)),
                  key=lambda key: precedence(key, rules[key]))


def judged(rules: Mapping[str, Mapping[str, Any]], packages: Sequence[tuple[str, str, str]]) -> list[dict[str, int]]:
    """What to make a finding of: for each rule that comes first for one of *packages* ``(ecosystem, name, version)``,
    that key and then every other key covering those packages, each with the index of the first package it covers."""
    out: dict[str, dict[str, int]] = {}
    for index, package in enumerate(packages):
        keys = covering(rules, *package)
        for key in keys:
            out.setdefault(keys[0], {}).setdefault(key, index)
    return list(out.values())


__all__ = ["FLAGGING_KINDS", "affects", "candidates", "covering", "is_verified", "judged", "precedence"]
