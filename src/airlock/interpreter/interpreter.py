"""A label-tracking interpreter for Airlock plans.

The interpreter walks the validated AST and evaluates it. Every value is a
:class:`~airlock.labels.Labeled`, and every operation produces a result whose sources are the
union of the sources of everything it read. Two extra rules close the obvious gaps:

* **Control-flow labels.** While executing the body of an ``if`` or ``for``, the sources of the
  condition (or the iterable) are pushed onto a *program-counter label*. Every assignment and
  every tool call inside that body is tainted with it. So ``if "yes" in email_body:
  send_money(...)`` is treated as influenced by the email, even though no argument came from it.
  The same holds for the short forms that decide whether something runs: ``a and b``, ``a or b``,
  ``b if a else c`` and ``a < b < c``.
* **Tool results.** A tool's output is labelled with the tool itself *plus* the labels of its
  arguments and the current program-counter label, whatever the host returns. A host cannot
  accidentally launder a label.

Known limitation (shared with most dynamic information-flow systems): a branch that is *not*
taken can still leak one bit through what did not happen. Airlock's policies are about which
tool calls may run with which inputs, so this matters only for exfiltration through the absence
of a call. It is documented, not solved.
"""

from __future__ import annotations

import ast
import operator
from collections.abc import Callable, ItemsView, Iterator, KeysView, Mapping, ValuesView
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Protocol

from airlock.interpreter.parser import PlanError, parse_plan
from airlock.labels import Labeled, Source, derive, join, tool_source


class PlanRuntimeError(RuntimeError):
    """The plan was valid but failed while running."""

    def __init__(self, message: str, node: ast.AST | None = None) -> None:
        line = getattr(node, "lineno", None)
        super().__init__(f"line {line}: {message}" if line else message)
        self.line = line


class StepLimitExceeded(PlanRuntimeError):
    pass


class ToolDispatcher(Protocol):
    """What the host provides to actually run a tool.

    ``context`` is the program-counter label at the call site: the sources that influenced
    *whether* this call happens. Policies use it together with the argument labels.
    """

    def __call__(
        self, name: str, args: Mapping[str, Labeled], context: frozenset[Source]
    ) -> Labeled: ...


@dataclass(frozen=True)
class CallRecord:
    """One tool call the plan made, as the interpreter saw it."""

    name: str
    args: dict[str, Labeled]
    context: frozenset[Source]
    result: Labeled
    line: int | None


_BIN_OPS: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}

_CMP_OPS: dict[type[ast.cmpop], Callable[[Any, Any], bool]] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
}

SAFE_BUILTINS: dict[str, Callable[..., Any]] = {
    "len": len,
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
    "min": min,
    "max": max,
    "sum": sum,
    "abs": abs,
    "round": round,
    "sorted": sorted,
    "list": list,
    "range": range,
}

# Non-mutating methods only. Mutation would change a container's contents without changing
# its label, which is exactly the kind of gap we want to avoid.
SAFE_METHODS: dict[type, frozenset[str]] = {
    str: frozenset(
        {
            "lower",
            "upper",
            "strip",
            "lstrip",
            "rstrip",
            "split",
            "join",
            "startswith",
            "endswith",
            "replace",
            "find",
            "count",
            "title",
        }
    ),
    list: frozenset({"index", "count", "copy"}),
    dict: frozenset({"get", "keys", "values", "items", "copy"}),
}

MAX_RANGE = 10_000
MAX_SEQUENCE = 100_000
MAX_INT_BITS = 4096
MAX_TOTAL = 1_000_000  # characters and items in one value, counting everything nested inside it
MAX_ROUND_DIGITS = 100


def total_size(value: Any, limit: int = MAX_TOTAL) -> int:
    """Characters and items in a value, nested ones included. Stops counting soon after ``limit``.

    ``x = [x, x]`` doubles what a value holds while its own length stays 2, so looking only at
    ``len`` would miss it.
    """
    total, todo = 0, [value]
    while todo and total <= limit:
        item = todo.pop()
        if isinstance(item, str):
            total += len(item)
        elif isinstance(item, list | tuple | dict):
            total += len(item)
            if total > limit:
                break
            if isinstance(item, dict):
                todo.extend(item.keys())
                todo.extend(item.values())
            else:
                todo.extend(item)
    return total


@dataclass
class Interpreter:
    """Runs one plan. Create a new instance per run."""

    tools: Mapping[str, ToolDispatcher]
    variables: dict[str, Labeled] = field(default_factory=dict)
    max_steps: int = 10_000

    calls: list[CallRecord] = field(default_factory=list, init=False)
    _steps: int = field(default=0, init=False)
    _pc: list[frozenset[Source]] = field(default_factory=list, init=False)

    # ---------- public API ----------

    def run(self, source: str) -> dict[str, Labeled]:
        """Parse, validate and run ``source``. Returns the final variables."""
        tree = parse_plan(source)
        for stmt in tree.body:
            self._exec(stmt)
        return self.variables

    @property
    def pc_label(self) -> frozenset[Source]:
        out: frozenset[Source] = frozenset()
        for label in self._pc:
            out |= label
        return out

    @contextmanager
    def _decided_by(self, *values: Labeled) -> Iterator[None]:
        """Whatever runs inside only runs because of ``values``."""
        self._pc.append(join(*values))
        try:
            yield
        finally:
            self._pc.pop()

    # ---------- statements ----------

    def _tick(self, node: ast.AST) -> None:
        self._steps += 1
        if self._steps > self.max_steps:
            raise StepLimitExceeded(f"plan exceeded {self.max_steps} steps", node)

    def _exec(self, stmt: ast.stmt) -> None:
        self._tick(stmt)
        match stmt:
            case ast.Expr(value=value):
                self._eval(value)
            case ast.Assign(targets=targets, value=value):
                result = self._eval(value)
                for target in targets:
                    self._assign(target, result, stmt)
            case ast.AugAssign(target=ast.Name(id=name), op=op, value=value):
                if name not in self.variables:
                    raise PlanRuntimeError(f"name '{name}' is not defined", stmt)
                right = self._eval(value)
                left = self.variables[name]
                fn = _BIN_OPS.get(type(op))
                if fn is None:
                    raise PlanRuntimeError("unsupported operator", stmt)
                self._assign(
                    stmt.target,
                    derive(self._apply(fn, left.value, right.value, stmt), left, right),
                    stmt,
                )
            case ast.If(test=test, body=body, orelse=orelse):
                cond = self._eval(test)
                with self._decided_by(cond):
                    for inner in body if cond.value else orelse:
                        self._exec(inner)
            case ast.For(target=target, iter=iter_node, body=body):
                iterable = self._eval(iter_node)
                items = iterable.value
                if isinstance(items, dict):
                    items = list(items)
                if not isinstance(items, list | tuple | str | range):
                    raise PlanRuntimeError(
                        "can only loop over lists, tuples, strings or ranges", stmt
                    )
                with self._decided_by(iterable):
                    for item in items:
                        self._assign(target, Labeled(item, iterable.sources), stmt)
                        for inner in body:
                            self._exec(inner)
            case ast.Pass():
                pass
            case _:
                raise PlanError(f"'{type(stmt).__name__}' is not allowed in plans", stmt)

    def _assign(self, target: ast.expr, value: Labeled, node: ast.AST) -> None:
        tainted = value.with_sources(self.pc_label)
        if isinstance(target, ast.Name):
            self.variables[target.id] = tainted
            return
        if isinstance(target, ast.Tuple):
            parts = tainted.value
            if not isinstance(parts, list | tuple) or len(parts) != len(target.elts):
                raise PlanRuntimeError("cannot unpack value into that many names", node)
            for elt, part in zip(target.elts, parts, strict=True):
                assert isinstance(elt, ast.Name)
                self.variables[elt.id] = Labeled(part, tainted.sources)
            return
        raise PlanError("invalid assignment target", node)

    # ---------- expressions ----------

    def _eval(self, node: ast.expr) -> Labeled:
        self._tick(node)
        match node:
            case ast.Constant(value=value):
                # Literals were written by the planner, which never sees untrusted data.
                return Labeled(value)
            case ast.Name(id=name):
                if name not in self.variables:
                    raise PlanRuntimeError(f"name '{name}' is not defined", node)
                return self.variables[name]
            case ast.List(elts=elts) | ast.Tuple(elts=elts):
                items = [self._eval(e) for e in elts]
                values = [i.value for i in items]
                made = values if isinstance(node, ast.List) else tuple(values)
                return derive(self._bounded(made, node), *items)
            case ast.Dict(keys=keys, values=vals):
                labeled: list[Labeled] = []
                out: dict[Any, Any] = {}
                for k, v in zip(keys, vals, strict=True):
                    if k is None:
                        raise PlanError("'**' in dict literals is not allowed", node)
                    lk, lv = self._eval(k), self._eval(v)
                    labeled += [lk, lv]
                    try:
                        out[lk.value] = lv.value
                    except TypeError as exc:
                        raise PlanRuntimeError(f"TypeError: {exc}", node) from exc
                return derive(self._bounded(out, node), *labeled)
            case ast.BinOp(left=left, op=op, right=right):
                lv, rv = self._eval(left), self._eval(right)
                fn = _BIN_OPS.get(type(op))
                if fn is None:
                    raise PlanRuntimeError("unsupported operator", node)
                return derive(self._apply(fn, lv.value, rv.value, node), lv, rv)
            case ast.UnaryOp(op=op, operand=operand):
                inner_val = self._eval(operand)
                if isinstance(op, ast.Not):
                    return derive(not inner_val.value, inner_val)
                sign = operator.neg if isinstance(op, ast.USub) else operator.pos
                return derive(self._invoke(sign, [inner_val.value], node), inner_val)
            case ast.BoolOp(op=op, values=values):
                # Short-circuit like Python, but every operand we looked at labels the result.
                seen: list[Labeled] = []
                result: Any = None
                for expr in values:
                    with self._decided_by(*seen):
                        current = self._eval(expr)
                    seen.append(current)
                    result = current.value
                    if isinstance(op, ast.And) and not result:
                        break
                    if isinstance(op, ast.Or) and result:
                        break
                return derive(result, *seen)
            case ast.Compare(left=left, ops=ops, comparators=comparators):
                seen = [self._eval(left)]
                ok = True
                for cmp_op, comp in zip(ops, comparators, strict=True):
                    with self._decided_by(*(seen if len(seen) > 1 else ())):
                        rhs = self._eval(comp)
                    seen.append(rhs)
                    cmp_fn = _CMP_OPS[type(cmp_op)]
                    if not self._apply(cmp_fn, seen[-2].value, rhs.value, node):
                        ok = False
                        break
                return derive(ok, *seen)
            case ast.IfExp(test=test, body=body, orelse=orelse):
                cond = self._eval(test)
                with self._decided_by(cond):
                    chosen = self._eval(body if cond.value else orelse)
                return derive(chosen.value, cond, chosen)
            case ast.Subscript(value=value, slice=slc):
                container = self._eval(value)
                if isinstance(slc, ast.Slice):
                    parts = [
                        self._eval(p) if p is not None else Labeled(None)
                        for p in (slc.lower, slc.upper, slc.step)
                    ]
                    key: Any = slice(*(p.value for p in parts))
                    return derive(self._index(container.value, key, node), container, *parts)
                idx = self._eval(slc)
                return derive(self._index(container.value, idx.value, node), container, idx)
            case ast.JoinedStr(values=values):
                pieces = [self._eval(v) for v in values]
                if sum(total_size(p.value) for p in pieces) > MAX_TOTAL:
                    raise PlanRuntimeError("value grew too large", node)
                return derive("".join(str(p.value) for p in pieces), *pieces)
            case ast.FormattedValue(value=value, format_spec=None, conversion=-1):
                inner = self._eval(value)
                return derive(str(self._bounded(inner.value, node)), inner)
            case ast.FormattedValue():
                raise PlanError("format specs and conversions in f-strings are not supported", node)
            case ast.Call():
                return self._call(node)
            case _:
                raise PlanError(f"'{type(node).__name__}' is not allowed here", node)

    def _bounded(self, value: Any, node: ast.AST) -> Any:
        if total_size(value) > MAX_TOTAL:
            raise PlanRuntimeError("value grew too large", node)
        return value

    def _apply(self, fn: Callable[[Any, Any], Any], a: Any, b: Any, node: ast.AST) -> Any:
        if fn is operator.mod and isinstance(a, str):
            # "%999999999d" % 1 would fill the memory before anything could check the result.
            raise PlanRuntimeError("'%' formatting is not supported; use an f-string", node)
        if fn is operator.mul:
            for seq, times in ((a, b), (b, a)):
                if (
                    isinstance(seq, str | list | tuple)
                    and isinstance(times, int)
                    and len(seq) * times > MAX_SEQUENCE
                ):
                    raise PlanRuntimeError("value grew too large", node)
        try:
            result = fn(a, b)
        except Exception as exc:  # arithmetic or type errors become plan errors
            raise PlanRuntimeError(f"{type(exc).__name__}: {exc}", node) from exc
        if isinstance(result, str | list | tuple) and len(result) > MAX_SEQUENCE:
            raise PlanRuntimeError("value grew too large", node)
        if isinstance(result, int) and result.bit_length() > MAX_INT_BITS:
            raise PlanRuntimeError("number grew too large", node)
        return self._bounded(result, node)

    def _index(self, container: Any, key: Any, node: ast.AST) -> Any:
        try:
            return container[key]
        except (KeyError, IndexError, TypeError) as exc:
            raise PlanRuntimeError(f"{type(exc).__name__}: {exc}", node) from exc

    # ---------- calls ----------

    def _call(self, node: ast.Call) -> Labeled:
        if isinstance(node.func, ast.Attribute):
            return self._method_call(node, node.func)
        assert isinstance(node.func, ast.Name)
        name = node.func.id
        if name in self.tools:
            return self._tool_call(name, node)
        if name in SAFE_BUILTINS:
            if node.keywords:
                raise PlanRuntimeError(f"'{name}' does not take keyword arguments", node)
            args = [self._eval(a) for a in node.args]
            if name == "range" and any(
                isinstance(a.value, int) and abs(a.value) > MAX_RANGE for a in args
            ):
                raise PlanRuntimeError(f"range is limited to {MAX_RANGE}", node)
            if name == "str":
                for a in args:
                    self._bounded(a.value, node)
            if name == "round" and any(
                isinstance(a.value, int) and abs(a.value) > MAX_ROUND_DIGITS for a in args[1:]
            ):
                raise PlanRuntimeError(f"round is limited to {MAX_ROUND_DIGITS} digits", node)
            value = self._invoke(SAFE_BUILTINS[name], [a.value for a in args], node)
            if name == "range":
                value = list(value)
            return derive(value, *args)
        raise PlanRuntimeError(f"unknown function '{name}'", node)

    def _tool_call(self, name: str, node: ast.Call) -> Labeled:
        if node.args:
            raise PlanRuntimeError(f"tool '{name}' must be called with keyword arguments", node)
        args: dict[str, Labeled] = {}
        for kw in node.keywords:
            assert kw.arg is not None
            args[kw.arg] = self._eval(kw.value)
        context = self.pc_label
        try:
            raw = self.tools[name](name, args, context)
        except PlanRuntimeError as exc:
            # Let callers (and the run inspector) point at the plan line that was blocked.
            if exc.line is None:
                exc.line = getattr(node, "lineno", None)
            raise
        # Whatever the host returned, the result is at least as tainted as its inputs.
        result = raw.with_sources({tool_source(name)} | join(*args.values()) | context)
        self.calls.append(CallRecord(name, args, context, result, getattr(node, "lineno", None)))
        return result

    def _method_call(self, node: ast.Call, func: ast.Attribute) -> Labeled:
        obj = self._eval(func.value)
        allowed = SAFE_METHODS.get(type(obj.value), frozenset())
        if func.attr not in allowed:
            raise PlanRuntimeError(
                f"method '{func.attr}' is not allowed on {type(obj.value).__name__}", node
            )
        if node.keywords:
            raise PlanRuntimeError("method calls do not take keyword arguments", node)
        args = [self._eval(a) for a in node.args]
        self._check_text_growth(obj.value, func.attr, [a.value for a in args], node)
        value = self._invoke(getattr(obj.value, func.attr), [a.value for a in args], node)
        if isinstance(value, KeysView | ValuesView | ItemsView):
            value = list(value)
        return derive(value, obj, *args)

    def _check_text_growth(self, text: Any, method: str, args: list[Any], node: ast.AST) -> None:
        """``replace`` and ``join`` can turn small inputs into huge text, so check first."""
        if not isinstance(text, str):
            return
        size = 0
        if method == "replace" and len(args) >= 2 and all(isinstance(a, str) for a in args[:2]):
            size = len(text) + text.count(args[0]) * len(args[1])
        elif method == "join" and args and isinstance(args[0], str | list | tuple):
            size = len(text) * len(args[0]) + total_size(args[0])
        if size > MAX_TOTAL:
            raise PlanRuntimeError("value grew too large", node)

    def _invoke(self, fn: Callable[..., Any], args: list[Any], node: ast.AST) -> Any:
        try:
            return fn(*args)
        except Exception as exc:
            raise PlanRuntimeError(f"{type(exc).__name__}: {exc}", node) from exc
