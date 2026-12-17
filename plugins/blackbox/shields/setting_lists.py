"""A shield setting's list, read item by item: one bad entry drops itself, never the whole list.

Independent review 2026-11-26, finding 5: each shield read its stored lists all-or-nothing, so one
invalid entry emptied a list while the shield still read "on" — ``protected: ['~/Taxes',
'Documents/x']`` protected nothing, one unknown agent id in ``sandboxed`` took every agent out of
the sandbox, a duplicate in Network Shield's ``protections`` turned the Threat Firewall off. A
stored list is now read with :func:`kept`: every entry the reader accepts stays (normalised, in
order, de-duplicated BEFORE the length cap), each dropped one is named by its position (never its
text — a protected path is the person's own), and the problems ride on the mode
(``ShieldMode.problems``) for the card to show. A settings WRITE stays strict (:func:`strict`:
refused with its sentence and nothing stored), over the same reading.

A save never changes an entry it was not asked to change — the ONE rule of every shield's lists
(:func:`saved_lists`, :func:`saved`): an entry that stays is written back exactly as it is stored, one
that could not be read is kept as it is, and a list the save does not name is not touched. Such an entry
goes only when the request says so by its text (:data:`REMOVE_UNREADABLE`).

Usage::

    found = kept(raw, canonical_item, MAX_PROTECTED, "file-shield.protected")
    found.values      # ("~/Taxes",)
    found.problems    # ("file-shield.protected[1] is not valid and is ignored",)
    strict(raw, canonical_item, MAX_PROTECTED)   # the values, or None when anything was dropped
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Sequence

#: Reads one stored entry: its normalised form, "" to skip it quietly (an empty line), None when invalid.
EntryReader = Callable[[Any], Optional[str]]


@dataclass(frozen=True)
class KeptList:
    """A stored list as read: *values* in force, *problems* one sentence per entry dropped."""

    values: tuple[str, ...] = ()
    problems: tuple[str, ...] = ()


def kept(raw: Any, read: EntryReader, limit: int, where: str) -> KeptList:
    """Every entry of *raw* that *read* accepts, de-duplicated, the first *limit* of them."""
    if not isinstance(raw, list):
        return KeptList(problems=(f"{where} is not a list and is ignored",))
    values: list[str] = []
    problems: list[str] = []
    for index, item in enumerate(raw):
        value = read(item)
        if value is None:
            problems.append(f"{where}[{index}] is not valid and is ignored")
        elif value:
            values.append(value)
    unique = tuple(dict.fromkeys(values))
    if len(unique) > limit:
        problems.append(f"{where}: only the first {limit} are used")
    return KeptList(unique[:limit], tuple(problems))


def strict(raw: Any, read: EntryReader, limit: int) -> Optional[tuple[str, ...]]:
    """The values of *raw* when every entry reads cleanly within *limit* (duplicates folded first); None otherwise."""
    found = kept(raw, read, limit, "")
    return None if found.problems else found.values


#: In a shield's section to SAVE only, never stored: ``{option: [text, …]}``, the unreadable entries to take out.
REMOVE_UNREADABLE = "remove_unreadable"


@dataclass(frozen=True)
class ListRule:
    """How one list option is stored: *name* and *read* as :func:`saved` takes them (*name* None: the
    same), its *limit*, and whether it *opens* something (an allow-list: see :func:`saved`)."""

    read: EntryReader
    limit: int
    name: Optional[EntryReader] = None
    opens: bool = False


def removals(raw: Mapping[str, Any]) -> dict[str, list[str]]:
    """The unreadable entries a request takes out on purpose, per option ({} when none)."""
    asked = raw.get(REMOVE_UNREADABLE)
    return {str(option): [str(text) for text in texts] for option, texts in (asked.items() if isinstance(asked, Mapping) else ())
            if isinstance(texts, list)}


def saved_lists(raw: Mapping[str, Any], chosen: Mapping[str, Any], stored: Mapping[str, Any], shown: Mapping[str, Any],
                rules: Mapping[str, ListRule]) -> dict[str, Optional[list[Any]]]:
    """What to write for each list option of *rules* that the request *raw* names: its entry in *chosen*
    (or, when only an unreadable entry is taken out, the list as *shown*) over the *stored* section. None:
    refused. An option the request does not name is left out, so its stored list stays."""
    gone = removals(raw)
    return {key: saved(chosen.get(key, list(shown.get(key, ()))), stored.get(key), rule.name or rule.read, rule.read, rule.limit,
                       opens=rule.opens, gone=gone.get(key, ()))
            for key, rule in rules.items() if key in chosen or key in gone}


def saved(chosen: Any, stored: Any, name: EntryReader, read: EntryReader, limit: int, *, opens: bool = False,
          gone: Sequence[str] = ()) -> Optional[list[Any]]:
    """The list to write for the request *chosen* over the *stored* one; None when *chosen* is refused.

    *name* gives the text a stored entry is listed (and asked for) by — "" or None: it is not listed, so
    no request can mean it and it is kept. An entry of *chosen* with a listed name is that stored entry,
    as stored; any other is new and read by *read*. A listed entry *chosen* leaves out is removed; an
    unlisted one only when *gone* has its text. An entry past the limit is kept past it: where the list
    *opens* something, a save that would bring one into force is refused."""
    if not isinstance(chosen, list):
        return None
    listed: dict[str, Any] = {}
    unlisted: list[Any] = []
    past_limit = False
    if isinstance(stored, str):
        stored = [[stored]]   # not a list, so never in force: kept as an entry that is not in force either
    for raw in stored if isinstance(stored, list) else [] if stored is None else [stored]:
        text = name(raw)
        if not text or (text not in listed and len(listed) >= limit):
            unlisted += [raw] if str(raw) not in gone else []
            past_limit = past_limit or bool(text)
        else:
            listed.setdefault(text, raw)
    entries: dict[str, Any] = {}
    for item in chosen:
        text = str(item or "").strip()
        if text not in listed:
            value = read(item)
            if value is None:
                return None
            text = value
        if text:
            entries.setdefault(text, listed.get(text, text))
    if len(entries) > limit or (opens and past_limit and len(entries) < limit):
        return None
    return [*entries.values(), *unlisted]


__all__ = ["REMOVE_UNREADABLE", "EntryReader", "KeptList", "ListRule", "kept", "removals", "saved", "saved_lists", "strict"]
