"""The tool gateway: the only way a plan can reach a real tool.

The interpreter calls the gateway for every tool call. The gateway asks the policy engine,
optionally asks a person, and only then runs the tool. Every decision is recorded so the audit
log and the run inspector can show exactly why a call ran or did not.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from airlock.interpreter.interpreter import PlanRuntimeError, ToolDispatcher
from airlock.labels import Labeled, Source, tool_source
from airlock.policy import Decision, PolicyEngine, ToolRequest, Verdict

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Tool:
    """A tool the plan may call.

    ``fn`` receives plain (unlabelled) keyword arguments and returns a plain value; labelling is
    the gateway's job, so tool authors cannot get it wrong.
    """

    name: str
    fn: Callable[..., Any]
    description: str = ""
    side_effects: bool = False


class ToolBlocked(PlanRuntimeError):
    """A policy denied the call, or a person rejected it. The plan stops."""

    def __init__(self, decision: Decision, tool: str) -> None:
        super().__init__(f"call to '{tool}' blocked by {decision.policy}: {decision.reason}")
        self.decision = decision
        self.tool = tool


Approver = Callable[[ToolRequest, Decision], bool]


def deny_all(_req: ToolRequest, _decision: Decision) -> bool:
    """Default approver for unattended runs: anything that needs a person is refused."""
    return False


@dataclass(frozen=True)
class AuditEntry:
    request: ToolRequest
    decision: Decision
    approved_by_human: bool | None
    executed: bool
    error: str | None = None


@dataclass
class Gateway:
    tools: Mapping[str, Tool]
    engine: PolicyEngine = field(default_factory=PolicyEngine)
    approver: Approver = deny_all
    audit: list[AuditEntry] = field(default_factory=list)

    def dispatchers(self) -> dict[str, ToolDispatcher]:
        """What to pass as ``Interpreter(tools=...)``."""
        return {name: self._dispatch for name in self.tools}

    def _dispatch(
        self, name: str, args: Mapping[str, Labeled], context: frozenset[Source]
    ) -> Labeled:
        tool = self.tools[name]
        req = ToolRequest(
            tool=name, args=dict(args), context=context, side_effects=tool.side_effects
        )
        decision = self.engine.check(req)
        approved: bool | None = None

        if decision.verdict is Verdict.ASK:
            approved = self.approver(req, decision)
            if not approved:
                self.audit.append(AuditEntry(req, decision, approved, executed=False))
                log.info("tool %s rejected by approver (%s)", name, decision.policy)
                raise ToolBlocked(decision, name)
        elif decision.verdict is Verdict.DENY:
            self.audit.append(AuditEntry(req, decision, None, executed=False))
            log.info("tool %s denied by %s", name, decision.policy)
            raise ToolBlocked(decision, name)

        plain = {k: v.value for k, v in args.items()}
        try:
            value = tool.fn(**plain)
        except Exception as exc:
            # Tool failures become labelled error values the plan can inspect, not crashes.
            log.warning("tool %s failed: %s", name, exc)
            self.audit.append(AuditEntry(req, decision, approved, executed=True, error=str(exc)))
            return Labeled(
                {"error": f"{type(exc).__name__}: {exc}"}, frozenset({tool_source(name)})
            )
        self.audit.append(AuditEntry(req, decision, approved, executed=True))
        return Labeled(value, frozenset({tool_source(name)}))
