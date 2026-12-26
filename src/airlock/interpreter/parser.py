"""Parse and validate plans written in Airlock's safe subset of Python.

The planner model writes a plan as Python source. We never ``exec`` it. Instead we parse it with
:mod:`ast`, reject anything outside a small whitelist of node types, and hand the tree to our own
interpreter, which attaches provenance labels to every value it computes.

The subset is deliberately small: assignments, ``if``, ``for``, calls, literals, arithmetic,
comparisons, boolean logic, subscripts, f-strings and whitelisted method calls. There are no
function definitions, imports, ``while`` loops, comprehensions, attribute reads, or names that
start with an underscore.
"""

from __future__ import annotations

import ast

ALLOWED_NODES: tuple[type[ast.AST], ...] = (
    ast.Module,
    ast.Expr,
    ast.Assign,
    ast.AugAssign,
    ast.If,
    ast.For,
    ast.Pass,
    ast.Name,
    ast.Load,
    ast.Store,
    ast.Constant,
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Subscript,
    ast.Slice,
    ast.BinOp,
    ast.UnaryOp,
    ast.BoolOp,
    ast.Compare,
    ast.IfExp,
    ast.Call,
    ast.keyword,
    ast.Attribute,
    ast.JoinedStr,
    ast.FormattedValue,
    # operators
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.USub,
    ast.UAdd,
    ast.Not,
    ast.And,
    ast.Or,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.Is,
    ast.IsNot,
)

MAX_PLAN_CHARS = 20_000


class PlanError(ValueError):
    """The plan is not valid Airlock plan code. Raised before anything runs."""

    def __init__(self, message: str, node: ast.AST | None = None) -> None:
        line = getattr(node, "lineno", None)
        super().__init__(f"line {line}: {message}" if line else message)
        self.line = line


def parse_plan(source: str) -> ast.Module:
    """Parse ``source`` and check that it only uses the safe subset."""
    if len(source) > MAX_PLAN_CHARS:
        raise PlanError(f"plan is longer than {MAX_PLAN_CHARS} characters")
    try:
        tree = ast.parse(source, mode="exec")
    except SyntaxError as exc:
        raise PlanError(f"syntax error: {exc.msg}") from exc
    except (RecursionError, MemoryError, ValueError) as exc:
        raise PlanError("the plan is nested too deeply or is not plain text") from exc
    method_targets = {
        id(node.func)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    for node in ast.walk(tree):
        _check_node(node)
        if isinstance(node, ast.Attribute) and id(node) not in method_targets:
            raise PlanError("reading attributes is not allowed; only method calls", node)
    return tree


def _check_node(node: ast.AST) -> None:
    if not isinstance(node, ALLOWED_NODES):
        raise PlanError(f"'{type(node).__name__}' is not allowed in plans", node)
    if isinstance(node, ast.Name) and node.id.startswith("_"):
        raise PlanError(f"name '{node.id}' may not start with an underscore", node)
    # Attributes are only allowed as the target of a method call (checked in the interpreter
    # against a whitelist). Private and dunder attributes are never allowed.
    if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
        raise PlanError(f"attribute '{node.attr}' may not start with an underscore", node)
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name | ast.Attribute):
            raise PlanError("only named functions and methods can be called", node)
        for kw in node.keywords:
            if kw.arg is None:
                raise PlanError("'**' arguments are not allowed", node)
    if isinstance(node, ast.Assign):
        for target in node.targets:
            _check_target(target)
    if isinstance(node, ast.AugAssign | ast.For):
        _check_target(node.target)
    if isinstance(node, ast.FormattedValue) and (node.format_spec or node.conversion != -1):
        raise PlanError("format specs and conversions in f-strings are not supported", node)
    if isinstance(node, ast.Dict) and None in node.keys:
        raise PlanError("'**' in dict literals is not allowed", node)
    if isinstance(node, ast.For) and node.orelse:
        raise PlanError("'for ... else' is not allowed", node)


def _check_target(target: ast.expr) -> None:
    if isinstance(target, ast.Name):
        return
    if isinstance(target, ast.Tuple) and all(isinstance(e, ast.Name) for e in target.elts):
        return
    raise PlanError("you can only assign to plain names or tuples of names", target)
