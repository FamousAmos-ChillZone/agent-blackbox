"""The incident report's records: one :class:`Section` per part of the machine, and the
:class:`IncidentReport` that holds them, bounded (:data:`MAX_REPORT_BYTES`).

Every section says whether it is complete and, when it is not, why — "could not tell" is never
"nothing". Each also says where it came from: ``helper`` (the root helper's own reading of the
system, the same collectors ``blackbox-inspect`` runs) or ``engine`` (Blackbox's own records:
SSH access, findings, the protection log, the agents' activity).

**The report is the machine's own word.** A compromised machine can lie; an organisation compares
it with what its investigators read through ``blackbox-inspect`` independently.

No section ever holds a file's contents, a command line (its length only), a prompt or a secret:
names, paths, hashes, counts, times and addresses only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from ...json_records import JsonValue

#: The report's schema name (bumped only for a change a reader must know about).
SCHEMA = "blackbox-incident-report/1"
#: The largest report, as JSON bytes.
MAX_REPORT_BYTES = 2 * 1024 * 1024
#: The widest window, in hours (30 days), and the default.
MAX_HOURS = 720
DEFAULT_HOURS = 24
#: The sections, in the order they are reported.
SECTION_NAMES = ("machine", "processes", "network", "logins", "ssh", "persistence", "recent_files", "blackbox", "agents")
Source = Literal["helper", "engine"]


@dataclass(frozen=True)
class Section:
    """One part of the report: *items* (plain JSON objects), whether it is *complete* and the
    *reason* when not, whether items were dropped to keep it bounded (*truncated*), its *source*
    and when it was read (*collected_at*, Unix seconds; 0 when nothing could be read)."""

    name: str
    complete: bool
    reason: str
    source: Source
    collected_at: float
    truncated: bool = False
    items: tuple[dict[str, JsonValue], ...] = field(default_factory=tuple)

    def as_json(self) -> dict[str, JsonValue]:
        return {"complete": self.complete, "reason": self.reason, "source": self.source, "collected_at": self.collected_at,
                "truncated": self.truncated, "items": [dict(item) for item in self.items]}


def unread(name: str, source: Source, reason: str) -> Section:
    """A section that could not be read at all, with why."""
    return Section(name=name, complete=False, reason=reason, source=source, collected_at=0.0)


@dataclass(frozen=True)
class IncidentReport:
    """The machine's own full diagnostic report for the last *hours* (see the module doc).

    ``as_json()`` gives ``{"schema", "generated_at", "hours", "complete", "truncated", "trust":
    "machine-reported", "sections": {<name>: Section.as_json()}}``; ``complete`` is true only when
    every section is."""

    generated_at: float
    hours: int
    sections: tuple[Section, ...]
    truncated: bool = False

    @property
    def complete(self) -> bool:
        return all(section.complete for section in self.sections)

    def section(self, name: str) -> Section:
        """The section called *name* (KeyError when there is none)."""
        for section in self.sections:
            if section.name == name:
                return section
        raise KeyError(name)

    def as_json(self) -> dict[str, JsonValue]:
        return {"schema": SCHEMA, "generated_at": self.generated_at, "hours": self.hours, "complete": self.complete,
                "truncated": self.truncated, "trust": "machine-reported",
                "sections": {section.name: section.as_json() for section in self.sections}}
