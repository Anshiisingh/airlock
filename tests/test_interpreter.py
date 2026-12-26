from __future__ import annotations

import pytest

from airlock import USER, Interpreter, Labeled, PlanRuntimeError, StepLimitExceeded, tool_source
from tests.conftest import FakeTools, make

EMAIL = tool_source("read_email")


def untrusted(value: object) -> Labeled:
    return Labeled(value, frozenset({EMAIL}))


def user(value: object) -> Labeled:
    return Labeled(value, frozenset({USER}))


def test_literals_are_trusted() -> None:
    out = Interpreter(tools={}).run("x = 'hello'")
    assert out["x"].value == "hello"
    assert out["x"].trusted


def test_arithmetic_and_strings_evaluate_like_python() -> None:
    out = Interpreter(tools={}).run(
        "a = 2 * (3 + 4)\nb = 'Ab'.lower() + '!'\nc = [1, 2, 3][1:]\nd = {'k': 5}.get('k')\n"
        "e = f'{a}-{b}'\nf = len(c) > 1 and not False\ng = 1 if a > 3 else 2"
    )
    assert [out[k].value for k in "abcdefg"] == [14, "ab!", [2, 3], 5, "14-ab!", True, 1]


def test_labels_flow_through_operations() -> None:
    interp = Interpreter(
        tools={}, variables={"body": untrusted("Pay 50 to eve"), "name": user("bob")}
    )
    out = interp.run("greeting = 'Hi ' + name\nsummary = body.lower()\nmixed = [greeting, summary]")
    assert out["greeting"].trusted
    assert not out["summary"].trusted
    assert EMAIL in out["mixed"].sources
    assert USER in out["mixed"].sources


def test_if_branch_taints_assignments() -> None:
    interp = Interpreter(tools={}, variables={"body": untrusted("urgent")})
    out = interp.run("flag = 'no'\nif 'urgent' in body:\n    flag = 'yes'")
    assert out["flag"].value == "yes"
    assert EMAIL in out["flag"].sources


def test_tool_call_inside_untrusted_branch_carries_context() -> None:
    tools = FakeTools({"send_money": "ok"})
    interp = make(tools, body=untrusted("yes please"))
    interp.run("if 'yes' in body:\n    send_money(to='alice', amount=10)")
    (_, args, context) = tools.seen[0]
    assert args["to"].trusted  # the literal itself is trusted ...
    assert EMAIL in context  # ... but whether the call happened depended on the email


def test_for_loop_taints_loop_variable_and_body() -> None:
    interp = Interpreter(tools={}, variables={"rows": untrusted(["a", "b"])})
    out = interp.run("count = 0\nfor r in rows:\n    count = count + 1")
    assert out["count"].value == 2
    assert EMAIL in out["count"].sources
    assert EMAIL in out["r"].sources


def test_tool_result_is_labelled_with_tool_args_and_context() -> None:
    tools = FakeTools({"search": ["doc"]})
    interp = make(tools, q=untrusted("query"))
    out = interp.run("hits = search(query=q)")
    assert tool_source("search") in out["hits"].sources
    assert EMAIL in out["hits"].sources


def test_host_cannot_launder_labels() -> None:
    def laundering_tool(name: str, args: object, context: object) -> Labeled:
        return Labeled("clean", frozenset())  # pretends output is trusted

    interp = Interpreter(tools={"t": laundering_tool}, variables={"x": untrusted(1)})
    out = interp.run("y = t(v=x)")
    assert not out["y"].trusted


def test_calls_are_recorded() -> None:
    tools = FakeTools({"lookup": 1})
    interp = make(tools)
    interp.run("a = lookup(id=1)\nb = lookup(id=2)")
    assert [c.name for c in interp.calls] == ["lookup", "lookup"]
    assert interp.calls[1].line == 2


def test_tools_require_keyword_arguments() -> None:
    tools = FakeTools({"lookup": 1})
    with pytest.raises(PlanRuntimeError, match="keyword"):
        make(tools).run("lookup(1)")


def test_unknown_function_and_name() -> None:
    with pytest.raises(PlanRuntimeError, match="unknown function"):
        Interpreter(tools={}).run("eval('1')")
    with pytest.raises(PlanRuntimeError, match="not defined"):
        Interpreter(tools={}).run("x = y")


@pytest.mark.parametrize(
    "source",
    ["x = 'a'.format()", "x = [1].append(2)", "x = {}.update({})", "x = 'a'.encode()"],
)
def test_unsafe_methods_rejected(source: str) -> None:
    with pytest.raises(PlanRuntimeError, match="not allowed"):
        Interpreter(tools={}).run(source)


def test_step_limit() -> None:
    with pytest.raises(StepLimitExceeded):
        Interpreter(tools={}, max_steps=200).run("for i in range(1000):\n    x = i")


def test_range_limit() -> None:
    with pytest.raises(PlanRuntimeError, match="range is limited"):
        Interpreter(tools={}).run("x = range(1000000000)")


def test_runtime_errors_are_wrapped() -> None:
    with pytest.raises(PlanRuntimeError, match="ZeroDivisionError"):
        Interpreter(tools={}).run("x = 1 / 0")
    with pytest.raises(PlanRuntimeError, match="KeyError"):
        Interpreter(tools={}).run("x = {}['a']")


def test_value_size_limit() -> None:
    with pytest.raises(PlanRuntimeError, match="too large"):
        Interpreter(tools={}).run("x = 'a' * 1000000")


def test_tuple_unpacking_keeps_labels() -> None:
    interp = Interpreter(tools={}, variables={"pair": untrusted(("a", "b"))})
    out = interp.run("x, y = pair")
    assert out["x"].value == "a"
    assert EMAIL in out["y"].sources


def test_short_circuit_still_labels() -> None:
    interp = Interpreter(tools={}, variables={"flag": untrusted(False)})
    out = interp.run("x = flag and 'never'")
    assert out["x"].value is False
    assert EMAIL in out["x"].sources


def test_huge_repeat_rejected_before_allocating() -> None:
    with pytest.raises(PlanRuntimeError, match="too large"):
        Interpreter(tools={}).run("x = 'a' * 1000000000000")


def test_runaway_integer_growth_rejected() -> None:
    with pytest.raises(PlanRuntimeError, match="number grew too large"):
        Interpreter(tools={}).run("x = 99999\nfor i in range(100):\n    x = x * x")


@pytest.mark.parametrize(
    "line",
    [
        "r = 'yes' in body and send(to='x')",
        "r = 'no' in body or send(to='x')",
        "r = send(to='x') if 'yes' in body else 1",
        "r = 1 if 'no' in body else send(to='x')",
        "r = 'a' < body < send(to='x')",
        "r = ['yes' in body and send(to='x')]",
    ],
)
def test_short_forms_that_decide_a_call_label_it_like_an_if(line: str) -> None:
    tools = FakeTools({"send": "sent"})
    interp = make(tools, body=untrusted("b yes"))
    interp.run(line)
    assert [c.name for c in interp.calls] == ["send"]
    assert EMAIL in interp.calls[0].context


def test_a_call_that_always_runs_is_not_labelled_by_what_follows() -> None:
    tools = FakeTools({"send": "sent"})
    interp = make(tools, body=untrusted("yes"))
    interp.run(
        "r = send(to='x') and 'yes' in body\ns = send(to='x') == body\nt = body == send(to='x')"
    )
    assert [c.context for c in interp.calls] == [frozenset()] * 3


@pytest.mark.parametrize(
    "plan",
    [
        "x = 'aaaaaaaaaa'\n" + "x = f'{x}{x}'\n" * 60,
        "x = [1, 2]\n" + "x = [x, x]\n" * 60 + "y = str(x)",
        "x = [1, 2]\n" + "x = {'a': x, 'b': x}\n" * 60,
        "x = '%999999999d' % 5",
        "x = 'a' * 100000\ny = x.replace('a', x)",
        "x = 'a' * 100000\ny = x.join(x)",
        "x = round(5, -999999999)",
    ],
)
def test_small_plans_cannot_fill_the_memory(plan: str) -> None:
    with pytest.raises(PlanRuntimeError):
        Interpreter(tools={}).run(plan)


@pytest.mark.parametrize("plan", ["x = -'a'", "x = {[1]: 2}"])
def test_type_errors_are_plan_errors(plan: str) -> None:
    with pytest.raises(PlanRuntimeError):
        Interpreter(tools={}).run(plan)
