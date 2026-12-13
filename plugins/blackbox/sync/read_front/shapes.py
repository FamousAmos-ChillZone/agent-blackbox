"""The read front relays a query only when it has the shape of one Blackbox's readers send (LES-238).

Ivan, LOOP-002 cycle 32: a read can cost the whole store (a whole-store aggregate, an unbounded scan,
a cross join), and the store does not cancel a query its client gave up on (LES-186), so a program
in the agent sandbox could keep the node busy until it is killed. A text check cannot tell an
expensive query from a cheap one. So the front classifies by what is KNOWN safe and refuses the
rest: the readers' own query shapes (``ruleset.reader_queries``), with the caps each reader keeps.

A query's shape is its words with every IRI, literal and number replaced by its type, and every run
of values (a VALUES block, a list, a group of pairs) collapsed into one. Two queries with the same
shape differ only in the values they carry: which rows they read, never the work the plan does on
each. What a value can still change is bounded by the caps: the run's length (``max_values``) and
the ``LIMIT`` / ``OFFSET`` numbers (``max_limit`` / ``max_offset``). An IRI in a graph or predicate
place and a literal in a function call are values too: the store's regex engine is linear time, and
every shape that reads by a graph without a VALUES list reads one asset, as its reader does.

This is a filter, not the store's own setting (LES-238): it is exact (a word added, moved or
dropped is another shape) and fails closed (a query it cannot read is refused).

Usage::

    refusal = refusal_of(query_text)     # "" when the query has a reader's shape and is within its caps
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from typing import Optional

#: One token at a position, in this order: space, a comment, a long string, a short string (each with
#: an optional language tag or datatype), an IRI, a variable, a number, a name (keyword, prefixed name,
#: function), a two-character operator, any one character.
_TOKEN = re.compile(r"""
    (?P<space>\s+)
  | (?P<comment>\#[^\n]*)
  | (?P<string>(?:\"\"\"(?:[^"\\]|\\.|"(?!""))*\"\"\"|'''(?:[^'\\]|\\.|'(?!''))*'''|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')
               (?:@[A-Za-z]+(?:-[A-Za-z0-9]+)*|\^\^(?:<[^<>"{}|^`\\\x00-\x20]*>|[A-Za-z][\w.\-]*:[\w.\-]*))?)
  | (?P<iri><[^<>"{}|^`\\\x00-\x20]*>)
  | (?P<variable>[?$][A-Za-z0-9_]+)
  | (?P<number>(?:\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?))
  | (?P<name>[A-Za-z_][\w\-]*(?::[\w\-.]*)?|:[\w\-.]*)
  | (?P<operator>&&|\|\||!=|<=|>=|\^\^)
  | (?P<other>.)
""", re.VERBOSE | re.DOTALL)
_VALUE_KINDS = {"string": "S", "iri": "I", "number": "N"}
#: A value placeholder after collapsing a run (with how many values it held).
_RUN = "V"


@dataclass(frozen=True)
class Shape:
    """A query's shape: ``text`` (words, with each run of values as ``V``), ``longest_run`` (the most
    values in one run), ``limit`` / ``offset`` (the numbers after those keywords; 0 when absent)."""

    text: str
    longest_run: int
    limit: int
    offset: int


def shape_of(query: str) -> Optional[Shape]:
    """The shape of *query*, or None when it cannot be read token by token."""
    words: list[tuple[str, str]] = []   # (kind, text): kind "value" for an IRI, literal or number
    for match in _TOKEN.finditer(query):
        kind = match.lastgroup
        if kind in ("space", "comment"):
            continue
        if kind == "other" and match.group() in "\"'<":   # an unclosed string or IRI: not readable one way
            return None
        if kind in _VALUE_KINDS:
            words.append(("value", match.group()))
        elif kind == "name" and match.group().upper() == "UNDEF":
            words.append(("value", "UNDEF"))
        else:
            words.append((kind or "", match.group()))
    limit = _number_after(words, "LIMIT")
    offset = _number_after(words, "OFFSET")
    if limit is None or offset is None:
        return None
    text, longest = _collapsed(words)
    return Shape(text=text, longest_run=longest, limit=limit, offset=offset)


def _number_after(words: list[tuple[str, str]], keyword: str) -> Optional[int]:
    """The number after the last *keyword* (0 when there is none); None when it is not a plain integer."""
    found = 0
    for index, (kind, text) in enumerate(words):
        if kind == "name" and text.upper() == keyword:
            following = words[index + 1][1] if index + 1 < len(words) else ""
            if not following.isdigit():
                return None
            found = int(following)
    return found


def _collapsed(words: list[tuple[str, str]]) -> tuple[str, int]:
    """The shape text and its longest run. A run is values, optionally separated by commas, and
    then consecutive bracketed groups of runs (``(a b) (c d)``) — each becomes one ``V``."""
    out: list[str] = []
    counts: list[int] = []   # per V in out: how many values it holds
    index = 0
    while index < len(words):
        kind, text = words[index]
        if kind == "value":
            held = 0
            while index < len(words) and (words[index][0] == "value"
                                          or (words[index][1] == "," and index + 1 < len(words) and words[index + 1][0] == "value")):
                held += words[index][0] == "value"
                index += 1
            out.append(_RUN)
            counts.append(held)
            continue
        out.append(text)
        index += 1
    # ( V ) ( V ) … → ( V ): a VALUES block of tuples, however many rows it carries.
    merged: list[str] = []
    merged_counts: list[int] = []
    run_index = 0
    position = 0
    while position < len(out):
        if out[position:position + 3] == ["(", _RUN, ")"]:
            total = counts[run_index]
            run_index += 1
            position += 3
            while out[position:position + 3] == ["(", _RUN, ")"]:
                total += counts[run_index]
                run_index += 1
                position += 3
            merged += ["(", _RUN, ")"]
            merged_counts.append(total)
            continue
        if out[position] == _RUN:
            merged_counts.append(counts[run_index])
            run_index += 1
        merged.append(out[position])
        position += 1
    return " ".join(merged), max(merged_counts, default=0)


@dataclass(frozen=True)
class _Caps:
    max_values: int
    max_limit: int
    max_offset: int


_known: dict[str, _Caps] = {}
_known_lock = threading.Lock()


def _known_shapes() -> dict[str, _Caps]:
    """Every reader shape with its caps, read from ``ruleset.reader_queries`` once (lazily: the front
    imports the readers only when it judges its first query)."""
    with _known_lock:
        if not _known:
            from ... import ruleset
            for query in ruleset.reader_queries():
                shape = shape_of(query.text)
                if shape is None:   # a reader query the front cannot read is a bug the drift test shows
                    continue
                caps = _known.get(shape.text)
                _known[shape.text] = _Caps(max(query.max_values, shape.longest_run, caps.max_values if caps else 0),
                                           max(query.max_limit, caps.max_limit if caps else 0),
                                           max(query.max_offset, caps.max_offset if caps else 0))
        return _known


def refusal_of(query: str) -> str:
    """Why the front refuses *query* ("" when it has a reader's shape and stays within its caps)."""
    shape = shape_of(query)
    if shape is None:
        return "the read front cannot read this query word by word"
    caps = _known_shapes().get(shape.text)
    if caps is None:
        return "the read front relays only the queries Blackbox's readers send"
    if shape.longest_run > caps.max_values:
        return f"the read front relays at most {caps.max_values} values in one list for this query"
    if shape.limit > caps.max_limit or shape.offset > caps.max_offset:
        return "the read front relays this query only with the LIMIT and OFFSET Blackbox's readers use"
    return ""
