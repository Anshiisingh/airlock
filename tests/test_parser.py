from __future__ import annotations

import pytest

from airlock import PlanError, parse_plan

ALLOWED = [
    "x = 1 + 2",
    "a, b = (1, 2)",
    "if x > 1:\n    y = 'big'\nelse:\n    y = 'small'",
    "for item in items:\n    total = total + item",
    "msg = f'hi {name}'",
    "name = s.strip().lower()",
    "d = {'a': 1}\nv = d['a']",
    "send_email(to=addr, body='hi')",
    "x = items[1:3]",
    "ok = a and not b",
]

REJECTED = [
    ("import os", "Import"),
    ("def f():\n    pass", "FunctionDef"),
    ("while True:\n    pass", "While"),
    ("x = [i for i in y]", "ListComp"),
    ("x = lambda: 1", "Lambda"),
    ("x = s.__class__", "underscore"),
    ("x = obj.attr", "reading attributes"),
    ("x = _secret", "underscore"),
    ("x.y = 1", "plain names"),
    ("f(**kw)", r"'\*\*'"),
    ("try:\n    x = 1\nexcept Exception:\n    pass", "Try"),
    ("with open('f') as f:\n    pass", "With"),
    ("x = (yield 1)", "Yield"),
    ("for i in y:\n    pass\nelse:\n    pass", "for ... else"),
    ("x = (1).__add__(2)", "underscore"),
    ("x = s[0](1)", "only named functions"),
    ("x = f'{a:>5}'", "format specs"),
    ("x = f'{a!r}'", "format specs"),
    ("x = {**a}", "dict literals"),
    ("x = " + "(" * 5000 + "1" + ")" * 5000, "syntax error|nested too deeply"),
    ("x = " + "-" * 50000 + "1", "longer than"),
    ("x = " + "-" * 15000 + "1", "nested too deeply"),
]


@pytest.mark.parametrize("source", ALLOWED)
def test_allowed_plans_parse(source: str) -> None:
    parse_plan(source)


@pytest.mark.parametrize(("source", "fragment"), REJECTED)
def test_rejected_plans(source: str, fragment: str) -> None:
    with pytest.raises(PlanError, match=fragment):
        parse_plan(source)


def test_syntax_error_is_plan_error() -> None:
    with pytest.raises(PlanError, match="syntax error"):
        parse_plan("x = (")


def test_overlong_plan_rejected() -> None:
    with pytest.raises(PlanError, match="longer than"):
        parse_plan("x = 1\n" * 5000)


def test_error_reports_line_number() -> None:
    with pytest.raises(PlanError) as info:
        parse_plan("x = 1\nimport os")
    assert info.value.line == 2
