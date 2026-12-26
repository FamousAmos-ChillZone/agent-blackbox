"""``lookup_value(value)``: what the threat graph says about one exact value (the engine's ``threats.lookup``,
engine SDK I1).

Usage::

    answer = ruleset.lookup_value("evil.example")            # a domain, an address, a URL, a hash, a wallet…
    answer = ruleset.lookup_value("npm:left-pad@1.3.0")       # a package: ecosystem:name@version
    answer.found, answer.outcome, answer.identifier, answer.rule

The value is read as every IOC type it is well-formed as (``kernel.threat_ids``) — or as a package — and the
compiled ruleset is asked (``Ruleset.ioc_rules`` / ``dependency_rules`` / ``package_rules``: the live lookup first, the
compiled rules after). ``outcome`` is ``hit``, ``clean`` or ``could-not-tell``: a lookup that could not tell is said
so, never read as clean (LES-PENDING-6de9d4). Exact values only: never a substring search (LES-186).

What is checked, and said (BB-PENDING-702925: a bare package name read as a domain only answered "not listed" while
the hook blocked the npm package): ``ecosystem:name@version`` is checked against every rule that covers that version
(:func:`_named_version`, BB-290: a package whose every version is listed read "not listed" when asked with one);
``ecosystem:name`` that ecosystem, any version, and so is a tag (``@latest``) or a range not read here; a bare name shaped like a package (:data:`PACKAGE_NAME`) in every ecosystem the graph holds, any
version, and as a domain too only when it is a plausible one (its last label a public suffix, or a reserved name);
anything else as the indicators it is. ``checked`` names every check made ("npm package", "domain", …), ``matches``
every identifier that matched, and ``hint`` asks for ``ecosystem:name@version`` whenever the check was not exact:
never a check claimed that was not made.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from ...kernel import public_suffix, threat_ids
from ..live import CLEAN, COULD_NOT_TELL, HIT

#: A package written ``ecosystem:name@version`` (a scoped npm name keeps its ``@scope/``), for an ecosystem Blackbox
#: names a dependency in (``threat_ids.PACKAGE_ECOSYSTEMS``): ``https://user@host`` or ``mailto:a@b`` is never a package.
PACKAGE = re.compile(r"^(" + "|".join(map(re.escape, threat_ids.PACKAGE_ECOSYSTEMS)) + r"):(@?[^@\s]+)@(\S(?:.*\S)?)$",
                     re.IGNORECASE)
#: One exact version, as every ecosystem writes it. Anything else after the ``@`` is a range or a tag: which version it
#: installs is known here only for an npm range (``threat_ids.versions``).
EXACT_VERSION = re.compile(r"=*v?\d[^\s@*<>=~^|,]*", re.IGNORECASE)
#: ``ecosystem:name`` with no version: that ecosystem, any version.
PACKAGE_ANY_VERSION = re.compile(r"^(" + "|".join(map(re.escape, threat_ids.PACKAGE_ECOSYSTEMS)) + r"):(@?[^@\s:]+)$",
                                 re.IGNORECASE)
#: A bare name a package registry could hold (npm's ``@scope/name``, PyPI's dots and dashes): letters, digits,
#: ``.``, ``-``, ``_``, starting with a letter or digit. An address, a URL or a hash is read as an indicator.
PACKAGE_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$", re.IGNORECASE)
#: Names reserved for documentation and private networks (RFC 2606, 6761, 6762): domains, though no public suffix lists them.
RESERVED_SUFFIXES = frozenset({"example", "test", "invalid", "localhost", "local", "onion", "internal", "arpa"})
#: The hint an answer carries when its check was not the exact one.
EXACT_HINT = "give ecosystem:name@version for an exact check"
#: The longest value looked up: a longer one is not read, and its answer is could-not-tell (never its first part's).
MAX_VALUE_CHARS = 2048
#: Why a value was not looked up.
TOO_LONG = f"the value is longer than {MAX_VALUE_CHARS} characters, so it was not read"
NO_KIND = "not a value the threat graph holds (a domain, an address, a URL, a hash, a wallet or ecosystem:name@version)"


@dataclass(frozen=True)
class ValueLookup:
    """What the graph says about one value: ``found``, the ``outcome``, the ``identifier`` matched and its ``rule``."""

    value: str
    found: bool = False
    outcome: str = CLEAN
    identifier: str = ""
    rule: Optional[Mapping[str, Any]] = None
    reason: str = ""
    #: Every check made: "<ecosystem> package" for each ecosystem asked, then the indicator types ("domain", …).
    checked: tuple[str, ...] = ()
    #: Every identifier that matched (several ecosystems may list one name).
    matches: tuple[str, ...] = ()
    #: :data:`EXACT_HINT` when the check was not an exact ``ecosystem:name@version``, else "".
    hint: str = ""


def _ioc_identifiers(value: str) -> list[str]:
    found = []
    for ioc_type in threat_ids.IOC_TYPES:
        canonical = threat_ids.normalize_ioc_value(ioc_type, value)
        if threat_ids.ioc_value_is_well_formed(ioc_type, canonical):
            found.append(threat_ids.ioc_identifier(ioc_type, value))
    return found


def _plausible_domain(name: str) -> bool:
    """Whether *name* could be a domain someone means: a dot, and a last label that is a public suffix or a reserved
    name. An unreadable suffix list answers yes (both are then checked: never a check left out)."""
    if "." not in name:
        return False
    suffixes = public_suffix.load().rules
    last = name.lower().rstrip(".").rpartition(".")[2]
    return not suffixes or last in suffixes or last in RESERVED_SUFFIXES


def _checks(text: str) -> tuple[list[tuple[str, str]], list[str], bool]:
    """(packages to check any version, indicator identifiers to check, whether the check is exact) for *text*."""
    named = PACKAGE_ANY_VERSION.match(text)
    if named:
        return [(named.group(1).lower(), named.group(2))], [], False
    identifiers = _ioc_identifiers(text)
    domains = [ident for ident in identifiers if ident.startswith("ioc:domain:")]
    if not PACKAGE_NAME.match(text) or len(domains) < len(identifiers):   # an address, a URL, a hash: an indicator
        return [], identifiers, True
    packages = [(ecosystem, text) for ecosystem in threat_ids.PACKAGE_ECOSYSTEMS]
    return packages, (domains if _plausible_domain(text) else []), False


def _checked(packages: list[tuple[str, str]], identifiers: list[str]) -> tuple[str, ...]:
    kinds = [f"{ecosystem} package" for ecosystem, _name in packages]
    kinds += [ident.split(":", 2)[1] for ident in identifiers]
    return tuple(dict.fromkeys(kinds))


def lookup_value(value: str, *, config: Any = None) -> ValueLookup:
    """The graph's answer for *value* (module doc)."""
    from ... import ruleset   # the package entry's ruleset (compiled once, shared); read at call time
    text = str(value or "").strip()
    if len(text) > MAX_VALUE_CHARS:   # an unread value has not been checked (LES-PENDING-d0a9dd)
        return ValueLookup(text[:MAX_VALUE_CHARS], outcome=COULD_NOT_TELL, reason=TOO_LONG)
    named = PACKAGE.match(text)
    if named and (EXACT_VERSION.fullmatch(named[3]) or threat_ids.versions.is_range(named[1], named[3])):
        return _named_version(ruleset.get(config), text, named[1].lower(), named[2], named[3])
    packages, identifiers, is_exact = ([(named[1].lower(), named[2])], [], False) if named else _checks(text)
    if not packages and not identifiers:
        return ValueLookup(text, reason=NO_KIND)
    rules = ruleset.get(config)
    answers = ([rules.package_rules(packages)] if packages else []) + ([rules.ioc_rules(identifiers)] if identifiers else [])
    found = {key: rule for answer in answers for key, rule in answer.rules.items()}
    checked, hint = _checked(packages, identifiers), "" if is_exact else EXACT_HINT
    if found:
        first = next(iter(found))
        return ValueLookup(text, True, HIT, first, found[first], checked=checked, matches=tuple(found), hint=hint)
    unknown = [answer for answer in answers if answer.outcome == COULD_NOT_TELL]
    return ValueLookup(text, False, COULD_NOT_TELL if unknown else CLEAN, reason=getattr(unknown[0], "reason", "") if unknown else "",
                       checked=checked, hint=hint)


def _named_version(rules: Any, text: str, ecosystem: str, name: str, version: str) -> ValueLookup:
    """``ecosystem:name@version``, an exact version or an npm range: every rule that covers it. That is its own rule in
    any spelling of the release, the whole-package rule (``@*``), and for a range each listed version it could install.
    A verified rule is named first, then the closest one."""
    candidates = [(ecosystem, name, spelling) for spelling in _spellings(ecosystem, version)]
    answer = rules.dependency_rules([*candidates, (ecosystem, name, "*")])
    covering = sorted((key for key, rule in answer.rules.items() if _covers(rule, ecosystem, version)),
                      key=lambda key: (answer.rules[key].get("source") == "community", key.endswith("@*"), key))
    checked = (f"{ecosystem} package",)
    if covering:
        return ValueLookup(text, True, HIT, covering[0], answer.rules[covering[0]], checked=checked, matches=tuple(covering))
    outcome = COULD_NOT_TELL if answer.outcome == COULD_NOT_TELL else CLEAN
    return ValueLookup(text, False, outcome, reason=getattr(answer, "reason", ""), checked=checked)


def _spellings(ecosystem: str, version: str) -> list[str]:
    """Every spelling of *version*, the given one first: PyPI's (``threat_ids.version_spellings``), and with or without
    the ``v`` or ``=`` people write before a number."""
    bare = version.lstrip("=").lstrip("vV")
    written = [version, *([bare, f"v{bare}"] if EXACT_VERSION.fullmatch(version) else [])]
    return list(dict.fromkeys(spelling for one in written for spelling in threat_ids.version_spellings(ecosystem, one)))


def _covers(rule: Mapping[str, Any], ecosystem: str, version: str) -> bool:
    """Whether *rule* covers *version*: one that lists the versions it affects (``affectedVersions``) covers only
    those, any spelling of them, or a range that could install one; every other rule covers what it was found by."""
    listed = rule.get("affectedVersions")
    return (not listed or any(spelling in listed for spelling in _spellings(ecosystem, version))
            or any(threat_ids.versions.admits(ecosystem, version, one) for one in listed))


__all__ = ["EXACT_HINT", "MAX_VALUE_CHARS", "NO_KIND", "TOO_LONG", "ValueLookup", "lookup_value"]
