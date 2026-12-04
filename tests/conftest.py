from __future__ import annotations

from collections.abc import Mapping

import pytest

from airlock import Interpreter, Labeled, Source, tool_source


class FakeTools:
    """Records tool calls and returns canned results labelled as tool output."""

    def __init__(self, results: Mapping[str, object] | None = None) -> None:
        self.results = dict(results or {})
        self.seen: list[tuple[str, dict[str, Labeled], frozenset[Source]]] = []

    def __call__(
        self, name: str, args: Mapping[str, Labeled], context: frozenset[Source]
    ) -> Labeled:
        self.seen.append((name, dict(args), context))
        return Labeled(self.results.get(name), frozenset({tool_source(name)}))

    def table(self, *names: str) -> dict[str, FakeTools]:
        return {n: self for n in names}


@pytest.fixture
def fake_tools() -> FakeTools:
    return FakeTools()


def make(tools: FakeTools, **variables: Labeled) -> Interpreter:
    return Interpreter(tools=tools.table(*tools.results.keys()), variables=dict(variables))
