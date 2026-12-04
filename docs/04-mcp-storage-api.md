# How it works: MCP tools, the audit log and the API (milestone M4)

## A correction to the original plan

The plan said Airlock would be "an MCP proxy that MCP clients connect to". While building it,
that turned out to be the wrong shape. If an outside MCP client (say, a chat app) connected to
Airlock, that client's own model would still read every tool result in one context window, and
labels would protect nothing. Labels only work where the **plan** is written by a model that
never sees tool output, and that model lives inside Airlock.

So Airlock is the MCP **client**: `src/airlock/mcp_adapter.py` connects to MCP servers, lists
their tools, and wraps each one as an Airlock tool. Everything an MCP server returns is labelled
with the tool that returned it, and every call goes through the policy gateway. Tools that do not
declare `readOnlyHint` are treated as having side effects.

`examples/email_mcp_server.py` is a small demo server with a poisoned email in the inbox. The
tests start it as a real subprocess and show the injection being blocked end to end.

## Audit log

`src/airlock/db.py` stores three tables (PostgreSQL in production, SQLite in fast tests):

- `runs`: request, plan, status (`completed`, `blocked`, `failed`), answer and its labels.
- `tool_calls`: every attempted call with each argument's value **and its sources**, the
  control-flow context, the verdict, the policy that decided, and the culprit sources.
- `approvals`: calls waiting for, or decided by, a person.

The schema is managed with Alembic (`migrations/`), and CI fails if the models and the migrations
drift apart (`alembic check`). Timestamps are stored with time zones.

Known gap: argument values are stored as-is. A redaction hook before storage is on the roadmap.

## API

| Method and path | Purpose |
| --- | --- |
| `POST /v1/runs` | Start a run (returns 202 and an id; runs execute in the background) |
| `GET /v1/runs` | Recent runs with a count of blocked calls |
| `GET /v1/runs/{id}` | Plan, status, answer and every tool call with labels and decisions |
| `GET /v1/runs/{id}/graph` | Sources, arguments and calls as a graph; culprit edges mark the path that caused a block |
| `GET /v1/approvals?status=pending` | Calls waiting for a person |
| `POST /v1/approvals/{id}` | Approve or reject (409 if already decided) |
| `GET /v1/policies` | Loaded policies per tool |
| `GET /healthz` | Liveness and database check |

Clients send `Authorization: Bearer <key>`. The server stores only the key's SHA-256 hash
(`AIRLOCK_API_KEY_HASH`) and compares in constant time. Errors use one shape:
`{"code": "...", "message": "..."}`.

Human approval: when a policy says *ask*, the run's background thread writes an `approvals` row
and waits for a decision through the API. If nobody decides within the timeout (5 minutes by
default), the approval expires and counts as a rejection: no silent approvals.

## Running it

```bash
cp .env.example .env            # add ANTHROPIC_API_KEY
export AIRLOCK_API_KEY_HASH=$(python -m airlock.server hash-key)
docker compose up --build       # Postgres + API on :8000, migrations run on start
```

Tests: `uv run pytest` (SQLite). To include PostgreSQL, set
`AIRLOCK_TEST_DATABASE_URL` to an empty test database; the suite creates and drops its tables.
