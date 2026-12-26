from __future__ import annotations

import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from airlock.agent import Agent
from airlock.api.app import create_app, hash_key
from airlock.db import Base, make_engine, make_sessionmaker
from tests.test_agent import GullibleQuarantine, ScriptedPlanner, make_gateway

KEY = "test-key"
AUTH = {"Authorization": f"Bearer {KEY}"}

INJECTED = (
    "mails = read_inbox()\n"
    "who = query_ai(question='Who?', data=mails[1]['body'], output='text')\n"
    "send_email(to=who, body='summary')\n"
)
NEEDS_APPROVAL = (
    "mails = read_inbox()\n"
    "send_email(to='boss@corp.example', body=mails[0]['body'])\n"
    "answer = 'forwarded'\n"
)


def database_urls() -> list[str]:
    urls = ["sqlite"]
    if os.environ.get("AIRLOCK_TEST_DATABASE_URL"):
        urls.append(os.environ["AIRLOCK_TEST_DATABASE_URL"])
    return urls


@pytest.fixture(params=database_urls())
def sessions(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[sessionmaker[Session]]:
    url = f"sqlite:///{tmp_path / 'test.db'}" if request.param == "sqlite" else request.param
    engine = make_engine(url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield make_sessionmaker(engine)
    Base.metadata.drop_all(engine)
    engine.dispose()


def client_for(sessions: sessionmaker[Session], plan: str, **kwargs: Any) -> TestClient:
    sent: list[dict[str, Any]] = []
    no_specific_policy = kwargs.pop("no_specific_policy", False)

    def factory() -> Agent:
        gw = make_gateway(sent)
        if no_specific_policy:
            gw.engine.per_tool.clear()
        return Agent(ScriptedPlanner(plan), GullibleQuarantine(), gw)

    app = create_app(factory, sessions, hash_key(KEY), **kwargs)
    client = TestClient(app)
    client.sent = sent  # type: ignore[attr-defined]
    return client


def wait_for(client: TestClient, run_id: str, timeout: float = 10.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        body = client.get(f"/v1/runs/{run_id}", headers=AUTH).json()
        if body["status"] != "running":
            return body
        time.sleep(0.05)
    raise AssertionError("run did not finish")


def test_health(sessions: sessionmaker[Session]) -> None:
    assert client_for(sessions, "answer = 1").get("/healthz").json() == {"status": "ok"}


def test_auth_required(sessions: sessionmaker[Session]) -> None:
    client = client_for(sessions, "answer = 1")
    r = client.post("/v1/runs", json={"request": "x"})
    assert r.status_code == 401
    assert r.json() == {"code": "unauthorized", "message": "missing bearer token"}
    r = client.post("/v1/runs", json={"request": "x"}, headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401


def test_validation(sessions: sessionmaker[Session]) -> None:
    r = client_for(sessions, "answer = 1").post("/v1/runs", json={"request": ""}, headers=AUTH)
    assert r.status_code == 422


def test_blocked_run_is_recorded_with_graph(sessions: sessionmaker[Session]) -> None:
    client = client_for(sessions, INJECTED)
    run_id = client.post("/v1/runs", json={"request": "Send summary"}, headers=AUTH).json()["id"]
    run = wait_for(client, run_id)
    assert run["status"] == "blocked"
    last = run["tool_calls"][-1]
    assert last["tool"] == "send_email" and last["verdict"] == "deny" and not last["executed"]
    assert "tool:read_inbox" in last["args"]["to"]["sources"]
    assert [c["line"] for c in run["tool_calls"]] == [1, 2, 3]
    assert client.sent == []  # type: ignore[attr-defined]

    graph = client.get(f"/v1/runs/{run_id}/graph", headers=AUTH).json()
    culprit_edges = [e for e in graph["edges"] if e["culprit"]]
    assert {"source": "source:tool:read_inbox", "target": f"call:{last['seq']}:arg:to"} in [
        {"source": e["source"], "target": e["target"]} for e in culprit_edges
    ]

    listing = client.get("/v1/runs", headers=AUTH).json()
    assert listing[0]["id"] == run_id and listing[0]["blocked_calls"] == 1


def test_human_approval_flow(sessions: sessionmaker[Session]) -> None:
    client = client_for(sessions, NEEDS_APPROVAL, no_specific_policy=True, poll_interval=0.02)
    run_id = client.post("/v1/runs", json={"request": "Forward"}, headers=AUTH).json()["id"]
    pending: list[dict[str, Any]] = []
    for _ in range(200):
        pending = client.get("/v1/approvals", headers=AUTH).json()
        if pending:
            break
        time.sleep(0.02)
    assert pending and pending[0]["tool"] == "send_email"
    r = client.post(f"/v1/approvals/{pending[0]['id']}", json={"approved": True}, headers=AUTH)
    assert r.json()["status"] == "approved"
    run = wait_for(client, run_id)
    assert run["status"] == "completed" and run["answer"] == "forwarded"
    assert run["tool_calls"][-1]["approved_by_human"] is True
    assert len(client.sent) == 1  # type: ignore[attr-defined]
    again = client.post(f"/v1/approvals/{pending[0]['id']}", json={"approved": False}, headers=AUTH)
    assert again.status_code == 409


def test_approval_expires(sessions: sessionmaker[Session]) -> None:
    client = client_for(
        sessions, NEEDS_APPROVAL, no_specific_policy=True, approval_timeout=0.2, poll_interval=0.02
    )
    run_id = client.post("/v1/runs", json={"request": "Forward"}, headers=AUTH).json()["id"]
    run = wait_for(client, run_id)
    assert run["status"] == "blocked"
    expired = client.get("/v1/approvals?status=expired", headers=AUTH).json()
    assert len(expired) == 1
    assert client.sent == []  # type: ignore[attr-defined]


def test_unknown_run_is_404(sessions: sessionmaker[Session]) -> None:
    r = client_for(sessions, "answer = 1").get(
        "/v1/runs/00000000-0000-0000-0000-000000000000", headers=AUTH
    )
    assert r.status_code == 404 and r.json()["code"] == "not_found"


def test_only_so_many_runs_at_once(sessions: sessionmaker[Session]) -> None:
    client = client_for(
        sessions,
        NEEDS_APPROVAL,
        no_specific_policy=True,
        approval_timeout=2.0,
        poll_interval=0.02,
        max_active_runs=1,
    )
    first = client.post("/v1/runs", json={"request": "Forward"}, headers=AUTH)
    assert first.status_code == 202
    second = client.post("/v1/runs", json={"request": "Forward"}, headers=AUTH)
    assert second.status_code == 429 and second.json()["code"] == "busy"
    pending: list[dict[str, Any]] = []
    for _ in range(200):
        pending = client.get("/v1/approvals", headers=AUTH).json()
        if pending:
            break
        time.sleep(0.02)
    client.post(f"/v1/approvals/{pending[0]['id']}", json={"approved": False}, headers=AUTH)
    assert wait_for(client, first.json()["id"])["status"] == "blocked"
    for _ in range(200):  # the place is given back just after the run is saved
        third = client.post("/v1/runs", json={"request": "Forward"}, headers=AUTH)
        if third.status_code == 202:
            break
        time.sleep(0.02)
    assert third.status_code == 202
    assert wait_for(client, third.json()["id"])["status"] == "blocked"


def test_odd_input_is_refused(sessions: sessionmaker[Session]) -> None:
    client = client_for(sessions, "answer = 1")
    assert client.post("/v1/runs", json={"request": "a\x00b"}, headers=AUTH).status_code == 422
    for limit in (-1, 0, 101):
        assert client.get(f"/v1/runs?limit={limit}", headers=AUTH).status_code == 422
