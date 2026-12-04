"""Production entry point: ``uvicorn --factory airlock.server:build_app``.

Configuration (environment variables):

* ``DATABASE_URL``: SQLAlchemy URL, e.g. ``postgresql+psycopg://airlock:airlock@db:5432/airlock``
* ``AIRLOCK_API_KEY_HASH``: SHA-256 hex digest of the API key clients send as a bearer token.
  Generate one with ``python -m airlock.server hash-key``. For local development only,
  ``AIRLOCK_DEV_NO_AUTH=1`` disables authentication.
* ``AIRLOCK_MCP_COMMAND``: command line of the MCP server to connect to (stdio). Defaults to the
  demo email server in ``examples/``.
* ``AIRLOCK_PLANNER_MODEL`` / ``AIRLOCK_QUARANTINE_MODEL``: Claude model IDs
  (default ``claude-opus-5-5``). ``ANTHROPIC_API_KEY`` must be set for runs to work.
"""

from __future__ import annotations

import getpass
import hashlib
import logging
import os
import shlex
import sys
from pathlib import Path

from fastapi import FastAPI
from mcp import StdioServerParameters

from airlock.agent import Agent
from airlock.api.app import create_app
from airlock.db import make_engine, make_sessionmaker
from airlock.gateway import Gateway
from airlock.labels import tool_source
from airlock.mcp_adapter import MCPConnection
from airlock.models import AnthropicModel
from airlock.policy import PolicyEngine, allowed_sources

log = logging.getLogger("airlock")

DEMO_SERVER = Path(__file__).resolve().parents[2] / "examples" / "email_mcp_server.py"


def demo_policies() -> PolicyEngine:
    """Policies for the demo email server: recipients must come from the user or contacts."""
    return PolicyEngine().add("send_email", allowed_sources("to", [tool_source("find_contact")]))


def build_app() -> FastAPI:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    url = os.environ["DATABASE_URL"]
    key_hash = os.environ.get("AIRLOCK_API_KEY_HASH")
    if not key_hash and os.environ.get("AIRLOCK_DEV_NO_AUTH") != "1":
        raise RuntimeError("set AIRLOCK_API_KEY_HASH (or AIRLOCK_DEV_NO_AUTH=1 for local dev)")
    if not key_hash:
        log.warning("authentication is DISABLED (AIRLOCK_DEV_NO_AUTH=1)")

    command = os.environ.get("AIRLOCK_MCP_COMMAND") or f"{sys.executable} {DEMO_SERVER}"
    parts = shlex.split(command)
    connection = MCPConnection(StdioServerParameters(command=parts[0], args=parts[1:]))
    connection.start()

    planner_model = os.environ.get("AIRLOCK_PLANNER_MODEL", "claude-opus-5-5")
    quarantine_model = os.environ.get("AIRLOCK_QUARANTINE_MODEL", "claude-opus-5-5")
    engine_template = demo_policies()

    def agent_factory() -> Agent:
        policies = PolicyEngine(
            per_tool={k: list(v) for k, v in engine_template.per_tool.items()},
            global_policies=list(engine_template.global_policies),
        )
        gateway = Gateway(tools=connection.tools, engine=policies)
        return Agent(AnthropicModel(planner_model), AnthropicModel(quarantine_model), gateway)

    sessions = make_sessionmaker(make_engine(url))
    app = create_app(agent_factory, sessions, key_hash, policies=engine_template.describe())
    app.router.on_shutdown.append(connection.close)
    return app


def _hash_key_cli() -> None:
    key = getpass.getpass("API key to hash: ")
    print(hashlib.sha256(key.encode()).hexdigest())


if __name__ == "__main__" and sys.argv[1:] == ["hash-key"]:
    _hash_key_cli()
