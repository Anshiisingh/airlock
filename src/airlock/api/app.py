"""HTTP API: start runs, read the audit log, and answer approval requests.

Runs execute in a background thread, because a run can pause for minutes while a person decides
on an approval. The approver used for API runs writes an ``approvals`` row and waits for it to
be decided through ``POST /v1/approvals/{id}``, or expires it after a timeout (treated as a
rejection).
"""

import hashlib
import hmac
import logging
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session, sessionmaker

from airlock.agent import Agent, RunResult, RunStatus
from airlock.db import (
    Approval,
    ApprovalStatus,
    Run,
    ToolCall,
    jsonable,
    labeled_json,
    record_result,
    utcnow,
)
from airlock.policy import Decision, ToolRequest

log = logging.getLogger(__name__)

AgentFactory = Callable[[], Agent]


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


def _no_null(value: str | None) -> str | None:
    if value and "\x00" in value:  # PostgreSQL cannot store it
        raise ValueError("null characters are not allowed")
    return value


class RunCreate(BaseModel):
    request: str = Field(min_length=1, max_length=4000)

    _plain = field_validator("request")(_no_null)


class RunCreated(BaseModel):
    id: uuid.UUID
    status: str


class ToolCallOut(BaseModel):
    seq: int
    tool: str
    args: dict[str, Any]
    context: list[str]
    verdict: str
    policy: str
    reason: str
    culprits: list[str]
    approved_by_human: bool | None
    executed: bool
    error: str | None
    line: int | None


class RunOut(BaseModel):
    id: uuid.UUID
    request: str
    status: str
    plan: str | None
    answer: Any
    answer_sources: list[str]
    error: str | None
    attempts: int
    created_at: str
    finished_at: str | None
    tool_calls: list[ToolCallOut]


class RunSummary(BaseModel):
    id: uuid.UUID
    request: str
    status: str
    created_at: str
    blocked_calls: int


class GraphNode(BaseModel):
    id: str
    kind: str  # "source" | "argument" | "call"
    label: str
    trusted: bool | None = None
    verdict: str | None = None


class GraphEdge(BaseModel):
    source: str
    target: str
    kind: str  # "data" | "control" | "argument"
    culprit: bool = False


class Graph(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class ApprovalOut(BaseModel):
    id: uuid.UUID
    run_id: uuid.UUID
    tool: str
    args: dict[str, Any]
    policy: str
    reason: str
    status: str
    note: str | None


class ApprovalDecision(BaseModel):
    approved: bool
    note: str | None = Field(default=None, max_length=1000)

    _plain = field_validator("note")(_no_null)


class ErrorBody(BaseModel):
    code: str
    message: str


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_app(
    agent_factory: AgentFactory,
    sessions: sessionmaker[Session],
    api_key_hash: str | None,
    approval_timeout: float = 300.0,
    poll_interval: float = 0.5,
    policies: dict[str, list[str]] | None = None,
    max_active_runs: int = 8,
) -> FastAPI:
    app = FastAPI(title="Airlock", version="0.1.0")
    # Every run holds a thread and may call a paid model, so only so many may be open at once.
    slots = threading.BoundedSemaphore(max_active_runs)

    @app.exception_handler(HTTPException)
    async def http_error(_req: Request, exc: HTTPException) -> JSONResponse:
        code = {401: "unauthorized", 404: "not_found", 409: "conflict", 429: "busy"}.get(
            exc.status_code, "error"
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=ErrorBody(code=code, message=str(exc.detail)).model_dump(),
        )

    def db() -> Iterator[Session]:
        with sessions() as session:
            yield session

    def auth(authorization: Annotated[str | None, Header()] = None) -> None:
        if api_key_hash is None:
            return
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer token")
        presented = hash_key(authorization.removeprefix("Bearer ").strip())
        if not hmac.compare_digest(presented, api_key_hash):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid API key")

    DB = Annotated[Session, Depends(db)]
    secured = [Depends(auth)]

    # ---------- run execution ----------

    def settle(
        s: Session, approval_id: uuid.UUID, status: ApprovalStatus, note: str | None = None
    ) -> bool:
        """Decide a pending approval. If two decisions arrive together, only the first counts."""
        changed = s.execute(
            update(Approval)
            .where(Approval.id == approval_id, Approval.status == ApprovalStatus.PENDING)
            .values(status=status, note=note, decided_at=utcnow())
            .returning(Approval.id)
        ).first()
        s.commit()
        return changed is not None

    def make_approver(run_id: uuid.UUID) -> Callable[[ToolRequest, Decision], bool]:
        def approver(req: ToolRequest, decision: Decision) -> bool:
            with sessions() as s:
                approval = Approval(
                    run_id=run_id,
                    tool=req.tool,
                    args={k: labeled_json(v) for k, v in req.args.items()},
                    policy=decision.policy,
                    reason=decision.reason,
                )
                s.add(approval)
                s.commit()
                approval_id = approval.id
            deadline = time.monotonic() + approval_timeout
            while time.monotonic() < deadline:
                with sessions() as s:
                    current = s.get(Approval, approval_id)
                    if current is not None and current.status != ApprovalStatus.PENDING:
                        return current.status == ApprovalStatus.APPROVED
                time.sleep(poll_interval)
            with sessions() as s:
                settle(s, approval_id, ApprovalStatus.EXPIRED)
                current = s.get(Approval, approval_id)
                return current is not None and current.status == ApprovalStatus.APPROVED

        return approver

    def execute(run_id: uuid.UUID, request: str) -> None:
        try:
            agent = agent_factory()
            agent.gateway.approver = make_approver(run_id)
            result = agent.run(request)
        except Exception as exc:  # never leave a run stuck in "running"
            log.exception("run %s crashed", run_id)
            result = RunResult(
                request, RunStatus.FAILED, None, None, error=f"internal error: {type(exc).__name__}"
            )
        try:
            with sessions() as s:
                run = s.get(Run, run_id)
                assert run is not None
                record_result(s, run, result)
                s.commit()
        finally:
            slots.release()

    # ---------- endpoints ----------

    @app.get("/healthz")
    def healthz(session: DB) -> dict[str, str]:
        session.execute(text("SELECT 1"))
        return {"status": "ok"}

    @app.post("/v1/runs", status_code=202, dependencies=secured)
    def create_run(body: RunCreate, session: DB) -> RunCreated:
        if not slots.acquire(blocking=False):
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS, "too many runs are open; try again later"
            )
        try:
            run = Run(request=body.request)
            session.add(run)
            session.commit()
            threading.Thread(target=execute, args=(run.id, body.request), daemon=True).start()
        except BaseException:
            slots.release()
            raise
        return RunCreated(id=run.id, status=run.status)

    @app.get("/v1/runs", dependencies=secured)
    def list_runs(session: DB, limit: Annotated[int, Query(ge=1, le=100)] = 20) -> list[RunSummary]:
        runs = session.scalars(select(Run).order_by(Run.created_at.desc()).limit(limit)).all()
        return [
            RunSummary(
                id=r.id,
                request=r.request,
                status=r.status,
                created_at=r.created_at.isoformat(),
                blocked_calls=sum(1 for c in r.tool_calls if not c.executed),
            )
            for r in runs
        ]

    def get_run_or_404(session: Session, run_id: uuid.UUID) -> Run:
        run = session.get(Run, run_id)
        if run is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
        return run

    @app.get("/v1/runs/{run_id}", dependencies=secured)
    def get_run(run_id: uuid.UUID, session: DB) -> RunOut:
        run = get_run_or_404(session, run_id)
        return RunOut(
            id=run.id,
            request=run.request,
            status=run.status,
            plan=run.plan,
            answer=run.answer,
            answer_sources=run.answer_sources,
            error=run.error,
            attempts=run.attempts,
            created_at=run.created_at.isoformat(),
            finished_at=run.finished_at.isoformat() if run.finished_at else None,
            tool_calls=[_call_out(c) for c in run.tool_calls],
        )

    @app.get("/v1/runs/{run_id}/graph", dependencies=secured)
    def get_graph(run_id: uuid.UUID, session: DB) -> Graph:
        return build_graph(get_run_or_404(session, run_id).tool_calls)

    @app.get("/v1/approvals", dependencies=secured)
    def list_approvals(
        session: DB, status_filter: Annotated[str, Query(alias="status")] = "pending"
    ) -> list[ApprovalOut]:
        rows = session.scalars(
            select(Approval).where(Approval.status == status_filter).order_by(Approval.created_at)
        ).all()
        return [_approval_out(a) for a in rows]

    @app.post("/v1/approvals/{approval_id}", dependencies=secured)
    def decide(approval_id: uuid.UUID, body: ApprovalDecision, session: DB) -> ApprovalOut:
        approval = session.get(Approval, approval_id)
        if approval is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "approval not found")
        verdict = ApprovalStatus.APPROVED if body.approved else ApprovalStatus.REJECTED
        first = settle(session, approval_id, verdict, body.note)
        session.refresh(approval)
        if not first:
            raise HTTPException(status.HTTP_409_CONFLICT, f"approval is already {approval.status}")
        return _approval_out(approval)

    @app.get("/v1/policies", dependencies=secured)
    def get_policies() -> dict[str, list[str]]:
        return policies or {}

    return app


def _call_out(c: ToolCall) -> ToolCallOut:
    return ToolCallOut(
        seq=c.seq,
        tool=c.tool,
        args=c.args,
        context=c.context,
        verdict=c.verdict,
        policy=c.policy,
        reason=c.reason,
        culprits=c.culprits,
        approved_by_human=c.approved_by_human,
        executed=c.executed,
        error=c.error,
        line=c.line,
    )


def _approval_out(a: Approval) -> ApprovalOut:
    return ApprovalOut(
        id=a.id,
        run_id=a.run_id,
        tool=a.tool,
        args=jsonable(a.args),
        policy=a.policy,
        reason=a.reason,
        status=a.status,
        note=a.note,
    )


def build_graph(calls: list[ToolCall]) -> Graph:
    """Sources -> arguments -> calls. Culprit edges are the path that caused a block."""
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []
    for call in calls:
        call_id = f"call:{call.seq}"
        nodes[call_id] = GraphNode(id=call_id, kind="call", label=call.tool, verdict=call.verdict)
        culprits = set(call.culprits)
        for arg_name, arg in call.args.items():
            arg_id = f"{call_id}:arg:{arg_name}"
            nodes[arg_id] = GraphNode(id=arg_id, kind="argument", label=arg_name)
            edges.append(
                GraphEdge(
                    source=arg_id,
                    target=call_id,
                    kind="argument",
                    culprit=bool(culprits & set(arg["sources"])),
                )
            )
            for src in arg["sources"]:
                src_id = f"source:{src}"
                nodes.setdefault(
                    src_id,
                    GraphNode(
                        id=src_id, kind="source", label=src, trusted=not src.startswith("tool:")
                    ),
                )
                edges.append(
                    GraphEdge(source=src_id, target=arg_id, kind="data", culprit=src in culprits)
                )
        for src in call.context:
            src_id = f"source:{src}"
            nodes.setdefault(
                src_id,
                GraphNode(id=src_id, kind="source", label=src, trusted=not src.startswith("tool:")),
            )
            edges.append(
                GraphEdge(source=src_id, target=call_id, kind="control", culprit=src in culprits)
            )
    return Graph(nodes=list(nodes.values()), edges=edges)
