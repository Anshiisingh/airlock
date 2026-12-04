"""Policies: decide whether a tool call may run, given the labels on its inputs.

A policy is a small function that looks at a :class:`ToolRequest` (tool name, labelled
arguments, and the control-flow context) and returns a :class:`Decision`, or ``None`` if it has
no opinion. The engine runs every policy that applies to the tool and keeps the most
restrictive answer: ``deny`` beats ``ask`` beats ``allow``.

Policies are plain Python on purpose. They are easy to unit-test, and a declarative format can
be layered on top later once we know which rules people actually write.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import IntEnum

from airlock.labels import Labeled, Source


class Verdict(IntEnum):
    # Ordered by restrictiveness so max() picks the strictest.
    ALLOW = 0
    ASK = 1
    DENY = 2

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class ToolRequest:
    tool: str
    args: Mapping[str, Labeled]
    context: frozenset[Source]
    side_effects: bool


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    policy: str
    reason: str
    # Untrusted sources that triggered the decision, for the explanation view.
    culprits: frozenset[Source] = frozenset()


Policy = Callable[[ToolRequest], Decision | None]


def _named(policy: Policy, name: str) -> Policy:
    """Give a policy closure a readable name for listings and logs."""
    policy.__name__ = name
    policy.__qualname__ = name
    return policy


def policy_name(policy: Policy) -> str:
    return getattr(policy, "__name__", repr(policy))


def _untrusted(sources: Iterable[Source]) -> frozenset[Source]:
    return frozenset(s for s in sources if not s.trusted)


# ---------------------------------------------------------------------------
# Built-in policy constructors
# ---------------------------------------------------------------------------


def trusted_args(*arg_names: str, verdict: Verdict = Verdict.DENY) -> Policy:
    """The named arguments must come only from trusted sources."""

    def policy(req: ToolRequest) -> Decision | None:
        for name in arg_names:
            if name in req.args:
                bad = req.args[name].untrusted_sources
                if bad:
                    return Decision(
                        verdict,
                        f"trusted_args({name})",
                        f"argument '{name}' was derived from untrusted data",
                        bad,
                    )
        return None

    return _named(policy, f"trusted_args({', '.join(arg_names)})")


def allowed_sources(arg_name: str, allowed: Iterable[Source]) -> Policy:
    """The argument may come only from the listed sources (plus trusted ones).

    Example: an email recipient may come from the user or from the ``contacts`` tool, but not
    from an email body.
    """
    allowed_set = frozenset(allowed)

    def policy(req: ToolRequest) -> Decision | None:
        if arg_name not in req.args:
            return None
        bad = req.args[arg_name].untrusted_sources - allowed_set
        if bad:
            names = ", ".join(sorted(str(s) for s in bad))
            return Decision(
                Verdict.DENY,
                f"allowed_sources({arg_name})",
                f"argument '{arg_name}' came from a source that is not allowed: {names}",
                bad,
            )
        return None

    sources = ", ".join(sorted(str(s) for s in allowed_set))
    return _named(policy, f"allowed_sources({arg_name}: {sources})")


def trusted_context(verdict: Verdict = Verdict.DENY) -> Policy:
    """Whether the call happens at all must not depend on untrusted data."""

    def policy(req: ToolRequest) -> Decision | None:
        bad = _untrusted(req.context)
        if bad:
            return Decision(
                verdict,
                "trusted_context",
                "this call only happens because of a decision based on untrusted data",
                bad,
            )
        return None

    return _named(policy, "trusted_context")


def default_side_effect_policy(req: ToolRequest) -> Decision | None:
    """Fallback for tools with side effects and no specific policy: ask a person if any input
    or the context is untrusted."""
    if not req.side_effects:
        return None
    bad = _untrusted(req.context)
    for value in req.args.values():
        bad |= value.untrusted_sources
    if bad:
        return Decision(
            Verdict.ASK,
            "default_side_effect",
            "a tool with side effects received untrusted input",
            bad,
        )
    return None


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


@dataclass
class PolicyEngine:
    """Holds policies per tool and returns the strictest decision."""

    per_tool: dict[str, list[Policy]] = field(default_factory=dict)
    global_policies: list[Policy] = field(default_factory=list)
    use_default_side_effect_policy: bool = True

    def add(self, tool: str, *policies: Policy) -> PolicyEngine:
        self.per_tool.setdefault(tool, []).extend(policies)
        return self

    def describe(self) -> dict[str, list[str]]:
        """Policy names per tool, for the API and the docs."""
        out = {tool: [policy_name(p) for p in ps] for tool, ps in self.per_tool.items()}
        if self.global_policies:
            out["*"] = [policy_name(p) for p in self.global_policies]
        return out

    def check(self, req: ToolRequest) -> Decision:
        candidates: list[Decision] = []
        specific = self.per_tool.get(req.tool, [])
        for policy in [*self.global_policies, *specific]:
            decision = policy(req)
            if decision is not None:
                candidates.append(decision)
        if not specific and self.use_default_side_effect_policy:
            fallback = default_side_effect_policy(req)
            if fallback is not None:
                candidates.append(fallback)
        if not candidates:
            return Decision(Verdict.ALLOW, "none", "no policy objected")
        return max(candidates, key=lambda d: d.verdict)
