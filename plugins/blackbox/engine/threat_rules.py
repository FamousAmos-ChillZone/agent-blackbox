"""What the verified threat graph says about one rule, by its identifier.

``threats.rule``: the findings screen's "From the threat graph" section (DEC-324).

Usage::

    threat_rules.rule(engine.wiring, "ioc:url:https://evil.example/x")   # -> models.ThreatRule, or None when unknown

It reads what the dashboard's ``GET /api/threat?tier=public`` reads, through the ruleset's entry: with the direct
graph backend ``ruleset.graph_lookup`` (a read that fails raises :class:`LookupError`: could not tell, never "no such
rule"), else ``ruleset.rule_detail`` — the compiled rule, then the node's point lookup of its subject when the node
answers. :func:`to_rule` maps that answer onto the record: graph text is untrusted, so each text loses its control
characters and is capped, each list is capped, and the rule's ``pattern`` (and its source text) has no field.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

from . import models

#: The longest identifier asked about (the threat lookup's own cap: ``ruleset.lookup_value`` reads no more).
MAX_RULE_ID_CHARS = 2048
#: The longest short fact (a kind, a package, a version, a tool), description, and reference or source kept.
MAX_FACT_CHARS, MAX_DESCRIPTION_CHARS, MAX_LINK_CHARS = 300, 4000, 2048
#: The most references and sources one rule carries.
MAX_REFERENCES, MAX_SOURCES = 50, 20

#: Each short fact of the record and the keys it is read from: the node's (``ruleset.one_rule.DETAIL_FIELDS``)
#: first, then the compiled rule's own spelling.
_FACTS: dict[str, tuple[str, ...]] = {
    "kind": ("kind",),
    "ecosystem": ("ecosystem",),
    "package": ("package", "packageName"),
    "version": ("version", "packageVersion"),
    "fixed_version": ("fixed_version",),
    "owasp": ("owasp",),
    "tool": ("tool", "toolName"),
    "arg_shape": ("arg_shape", "argShape"),
    "ioc_type": ("ioc_type", "iocType"),
    "source_id": ("sourceId",),
    "skill": ("skill", "skillName"),
    "skill_version": ("skill_version", "skillVersion"),
    "danger_shape": ("danger_shape", "dangerShape"),
    "contributor": ("contributor",),
    "modified": ("modified",),
}


def rule(wiring: Any, identifier: str) -> Optional[models.ThreatRule]:
    """The verified rule *identifier* through *wiring* (``engine.Wiring``: the settings, the node's client and its
    probe); None when the graph does not list it."""
    from .. import ruleset
    from ..kernel import config, constants
    from ..kernel.dkg_client import DkgError
    cfg = wiring.config()
    if config.reads_graph_directly(cfg):
        try:
            found = ruleset.graph_lookup(cfg, identifier)
        except DkgError as exc:
            raise LookupError(str(exc) or "the threat graph could not be asked") from exc
        return None if found is None else to_rule(identifier, found)
    # Skip the point lookup on a node that is not answering, so a rule read never hangs on a dead node.
    detail = ruleset.rule_detail(ruleset.peek(cfg), lambda: wiring.graph_client(cfg) if wiring.node_reachable(cfg) else None,
                                 identifier, "public", view=constants.VIEW_VERIFIABLE_MEMORY,
                                 where=lambda _client: (cfg.context_graph_id, None))
    return to_rule(identifier, detail) if detail.get("found") else None


def _text(value: object, cap: int) -> str:
    from ..kernel import display_safety
    return display_safety.strip_controls(value)[:cap] if isinstance(value, (str, int, float)) else ""


def _texts(values: object, most: int) -> tuple[str, ...]:
    kept = (_text(value, MAX_LINK_CHARS) for value in (values if isinstance(values, (list, tuple)) else ()))
    return tuple(value for value in kept if value)[:most]


def _fact(found: Mapping[str, Any], keys: tuple[str, ...]) -> str:
    return next((text for text in (_text(found.get(key), MAX_FACT_CHARS) for key in keys) if text), "")


def to_rule(identifier: str, found: Mapping[str, Any]) -> models.ThreatRule:
    """*found* (the ruleset's detail of *identifier*, or a direct lookup's rule) as the public record. ``category`` is
    the identifier's own kind of rule: a compiled file-access rule's ``category`` is its file category."""
    from ..kernel import threat_ids
    category = threat_ids.category_for(identifier)
    file_category = _fact(found, ("file_category",))
    if not file_category and category == "fileaccess" and found.get("category") != category:
        file_category = _text(found.get("category"), MAX_FACT_CHARS)
    return models.ThreatRule(
        identifier=_text(identifier, MAX_RULE_ID_CHARS), category=category, file_category=file_category,
        description=_text(found.get("description"), MAX_DESCRIPTION_CHARS),
        references=_texts(found.get("references"), MAX_REFERENCES), sources=_texts(found.get("sources"), MAX_SOURCES),
        **{name: _fact(found, keys) for name, keys in _FACTS.items()})


__all__ = ["MAX_RULE_ID_CHARS", "rule", "to_rule"]
