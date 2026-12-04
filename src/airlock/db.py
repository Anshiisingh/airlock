"""Audit log storage (PostgreSQL in production; SQLite works for tests).

Three tables:

* ``runs``: one row per user request: the plan, final status and answer.
* ``tool_calls``: every tool call the plan attempted, with each argument's value and labels,
  the control-flow context, and the policy decision. This is what the run inspector draws.
* ``approvals``: calls that a policy sent to a person, and what the person decided.
"""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime
from typing import Any, ClassVar

from sqlalchemy import JSON, DateTime, ForeignKey, String, Text, create_engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)

from airlock.agent import RunResult
from airlock.labels import Labeled

JSONType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map: ClassVar[dict[Any, Any]] = {datetime: DateTime(timezone=True)}


class ApprovalStatus(enum.StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


class Run(Base):
    __tablename__ = "runs"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    request: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="running", index=True)
    plan: Mapped[str | None] = mapped_column(Text)
    answer: Mapped[Any] = mapped_column(JSONType, nullable=True)
    answer_sources: Mapped[list[str]] = mapped_column(JSONType, default=list)
    error: Mapped[str | None] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(default=0)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    finished_at: Mapped[datetime | None]

    tool_calls: Mapped[list[ToolCall]] = relationship(
        back_populates="run", order_by="ToolCall.seq", cascade="all, delete-orphan"
    )


class ToolCall(Base):
    __tablename__ = "tool_calls"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    seq: Mapped[int]
    tool: Mapped[str] = mapped_column(String(200))
    # {"arg": {"value": ..., "sources": ["tool:read_inbox", ...]}}
    args: Mapped[dict[str, Any]] = mapped_column(JSONType)
    context: Mapped[list[str]] = mapped_column(JSONType, default=list)
    verdict: Mapped[str] = mapped_column(String(8))
    policy: Mapped[str] = mapped_column(String(200))
    reason: Mapped[str] = mapped_column(Text)
    culprits: Mapped[list[str]] = mapped_column(JSONType, default=list)
    approved_by_human: Mapped[bool | None]
    executed: Mapped[bool]
    error: Mapped[str | None] = mapped_column(Text)
    line: Mapped[int | None]

    run: Mapped[Run] = relationship(back_populates="tool_calls")


class Approval(Base):
    __tablename__ = "approvals"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    tool: Mapped[str] = mapped_column(String(200))
    args: Mapped[dict[str, Any]] = mapped_column(JSONType)
    policy: Mapped[str] = mapped_column(String(200))
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default=ApprovalStatus.PENDING, index=True)
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    decided_at: Mapped[datetime | None]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_engine(url: str) -> Engine:
    return create_engine(url, pool_pre_ping=True)


def make_sessionmaker(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(engine, expire_on_commit=False)


def jsonable(value: Any) -> Any:
    """Best-effort conversion of tool values to JSON-safe data for storage."""
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, list | tuple):
        return [jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    return repr(value)


def labeled_json(item: Labeled) -> dict[str, Any]:
    return {"value": jsonable(item.value), "sources": sorted(str(s) for s in item.sources)}


def record_result(session: Session, run: Run, result: RunResult) -> None:
    """Copy a finished agent run into its database rows."""
    run.status = result.status.value
    run.plan = result.plan
    run.error = result.error
    run.attempts = result.attempts
    run.answer = jsonable(result.answer.value) if result.answer is not None else None
    run.answer_sources = (
        sorted(str(s) for s in result.answer.sources) if result.answer is not None else []
    )
    run.finished_at = utcnow()
    executed_lines = iter([c.line for c in result.calls])
    for seq, entry in enumerate(result.audit):
        req, decision = entry.request, entry.decision
        line = next(executed_lines, None) if entry.executed else result.blocked_line
        run.tool_calls.append(
            ToolCall(
                seq=seq,
                tool=req.tool,
                args={k: labeled_json(v) for k, v in req.args.items()},
                context=sorted(str(s) for s in req.context),
                verdict=str(decision.verdict),
                policy=decision.policy,
                reason=decision.reason,
                culprits=sorted(str(s) for s in decision.culprits),
                approved_by_human=entry.approved_by_human,
                executed=entry.executed,
                error=entry.error,
                line=line,
            )
        )
