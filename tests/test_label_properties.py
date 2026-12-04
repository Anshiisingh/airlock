"""Property tests for the core guarantee: labels are never lost.

Hypothesis generates random expressions and plans. Whatever it builds, a value computed from
labelled inputs must carry at least the union of those inputs' sources.
"""

from __future__ import annotations

import re

from hypothesis import given, settings
from hypothesis import strategies as st

from airlock import USER, Interpreter, Labeled, Source, tool_source

VARS = ["v0", "v1", "v2", "v3"]
SOURCES = [USER, tool_source("email"), tool_source("web"), tool_source("files")]

labels = st.frozensets(st.sampled_from(SOURCES), max_size=3)
env_strategy = st.fixed_dictionaries(
    {name: st.builds(Labeled, st.integers(-50, 50), labels) for name in VARS}
)

leaf = st.one_of(st.sampled_from(VARS), st.integers(0, 9).map(str))


def _combine(children: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    binary = st.tuples(children, st.sampled_from(["+", "-", "*", "<", "==", "!="]), children).map(
        lambda t: f"({t[0]} {t[1]} {t[2]})"
    )
    as_list = st.tuples(children, children).map(lambda t: f"len([{t[0]}, {t[1]}]) + {t[0]}")
    negate = children.map(lambda c: f"(-{c})")
    return st.one_of(binary, as_list, negate)


expressions = st.recursive(leaf, _combine, max_leaves=12)


def referenced(expr: str) -> set[str]:
    return set(re.findall(r"\bv\d\b", expr))


def union(env: dict[str, Labeled], names: set[str]) -> frozenset[Source]:
    out: frozenset[Source] = frozenset()
    for n in names:
        out |= env[n].sources
    return out


@settings(max_examples=300)
@given(env=env_strategy, expr=expressions)
def test_expression_result_carries_all_input_labels(env: dict[str, Labeled], expr: str) -> None:
    out = Interpreter(tools={}, variables=dict(env)).run(f"result = {expr}")
    assert out["result"].sources >= union(env, referenced(expr))


@settings(max_examples=300)
@given(env=env_strategy, cond=expressions, then_value=st.integers(0, 9))
def test_branch_assignments_carry_condition_labels(
    env: dict[str, Labeled], cond: str, then_value: int
) -> None:
    plan = f"y = 0\nif {cond}:\n    y = {then_value}\nelse:\n    y = {then_value + 1}"
    out = Interpreter(tools={}, variables=dict(env)).run(plan)
    assert out["y"].sources >= union(env, referenced(cond))


@settings(max_examples=200)
@given(env=env_strategy, cond=expressions, arg=expressions)
def test_tool_calls_see_argument_and_control_labels(
    env: dict[str, Labeled], cond: str, arg: str
) -> None:
    seen: list[tuple[dict[str, Labeled], frozenset[Source]]] = []

    def tool(name: str, args: dict[str, Labeled], context: frozenset[Source]) -> Labeled:
        seen.append((dict(args), context))
        return Labeled(None)

    plan = f"if {cond}:\n    act(x={arg})\nelse:\n    act(x={arg})"
    interp = Interpreter(tools={"act": tool}, variables=dict(env))
    interp.run(plan)
    args, context = seen[0]
    assert context >= union(env, referenced(cond))
    assert args["x"].sources >= union(env, referenced(arg))
    assert interp.calls[0].result.sources >= args["x"].sources | context | {tool_source("act")}
