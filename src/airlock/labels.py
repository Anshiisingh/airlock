"""Provenance labels.

Every value the runtime handles is wrapped in a :class:`Labeled`, which records the set of
*sources* the value was derived from. A source is either the user (trusted) or a specific tool
output (untrusted unless a policy says otherwise).

Labels only ever grow: any value computed from labelled inputs carries the union of their
sources. That monotonic rule is the core safety property, and it is what the property tests in
``tests/test_label_properties.py`` check.

Granularity is per value, not per character. A list built from one trusted and one untrusted
string is untrusted as a whole. This is coarser than it could be, but it is simple to reason
about and never under-labels.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class SourceKind(StrEnum):
    USER = "user"
    TOOL = "tool"
    SYSTEM = "system"


@dataclass(frozen=True, order=True)
class Source:
    """Where a piece of data came from."""

    kind: SourceKind
    name: str = ""

    def __str__(self) -> str:
        return self.kind.value if not self.name else f"{self.kind.value}:{self.name}"

    @property
    def trusted(self) -> bool:
        return self.kind in (SourceKind.USER, SourceKind.SYSTEM)


USER = Source(SourceKind.USER)
SYSTEM = Source(SourceKind.SYSTEM)


def tool_source(tool_name: str) -> Source:
    return Source(SourceKind.TOOL, tool_name)


@dataclass(frozen=True)
class Labeled:
    """A plain Python value plus the set of sources it was derived from."""

    value: Any
    sources: frozenset[Source] = field(default_factory=frozenset)

    @property
    def trusted(self) -> bool:
        return all(s.trusted for s in self.sources)

    @property
    def untrusted_sources(self) -> frozenset[Source]:
        return frozenset(s for s in self.sources if not s.trusted)

    def with_sources(self, extra: Iterable[Source]) -> Labeled:
        return Labeled(self.value, self.sources | frozenset(extra))

    def __repr__(self) -> str:
        names = ", ".join(sorted(str(s) for s in self.sources)) or "-"
        return f"Labeled({self.value!r}, [{names}])"


def join(*labeled: Labeled) -> frozenset[Source]:
    """Union of the sources of all given values."""
    out: frozenset[Source] = frozenset()
    for item in labeled:
        out |= item.sources
    return out


def derive(value: Any, *inputs: Labeled, extra: Iterable[Source] = ()) -> Labeled:
    """Build a new labelled value whose sources are the union of its inputs' sources."""
    return Labeled(value, join(*inputs) | frozenset(extra))
