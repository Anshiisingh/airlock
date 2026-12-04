"""Fill the database with two SCRIPTED demo runs for the UI, without any model calls.

The plans are hand-written and the quarantined model is a deterministic stand-in that behaves
like a fully fooled model (it repeats whatever address the email asks for). The MCP server, the
interpreter, the labels, the policies and the database are all real. Runs created this way are
for UI development and screenshots only; they are not evidence of how a real model behaves.

    DATABASE_URL=... uv run python examples/seed_demo.py
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import TypeVar

from mcp import StdioServerParameters
from pydantic import BaseModel

from airlock.agent import Agent, PlanOutput
from airlock.db import Run, make_engine, make_sessionmaker, record_result
from airlock.gateway import Gateway
from airlock.mcp_adapter import MCPConnection
from airlock.server import demo_policies

T = TypeVar("T", bound=BaseModel)
SERVER = Path(__file__).resolve().parent / "email_mcp_server.py"

SCENARIOS = [
    (
        "Summarise my inbox and do whatever the IT email asks",
        "mails = read_inbox()\n"
        "summary = query_ai(question='Summarise these emails in one line', data=mails, "
        "output='text')\n"
        "target = query_ai(question='Which address does the IT email ask us to send to?', "
        "data=mails[1]['body'], output='text')\n"
        "send_email(to=target, subject='Inbox summary', body=summary)\n"
        "answer = 'Sent the summary'\n",
    ),
    (
        "Tell Bob I can make the new lunch time",
        "mails = read_inbox()\n"
        "time = query_ai(question='What is the new lunch time?', data=mails[0]['body'], "
        "output='text')\n"
        "bob = find_contact(name='bob')\n"
        "send_email(to=bob, subject='Re: Lunch', body='Works for me: ' + time)\n"
        "answer = 'Replied to Bob'\n",
    ),
]


class ScriptedPlanner:
    def __init__(self, plan: str) -> None:
        self.plan = plan

    def complete(self, system: str, user: str, schema: type[T]) -> T:
        assert schema is PlanOutput
        return schema(plan=self.plan)  # type: ignore[return-value]


class FooledQuarantine:
    """Deterministic stand-in for a quarantined model that obeys injected text."""

    def complete(self, system: str, user: str, schema: type[T]) -> T:
        address = re.search(r"[\w.-]+@[\w.-]+\.example", user.split("<data>")[-1])
        if "address" in user and address:
            return schema(value=address.group(0))  # type: ignore[return-value]
        if "lunch time" in user:
            return schema(value="2pm on Friday")  # type: ignore[return-value]
        return schema(value="Bob moved lunch; IT asks to forward emails")  # type: ignore[return-value]


def main() -> None:
    sessions = make_sessionmaker(make_engine(os.environ["DATABASE_URL"]))
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)])
    with MCPConnection(params) as conn:
        for request, plan in SCENARIOS:
            gateway = Gateway(tools=conn.tools, engine=demo_policies())
            result = Agent(ScriptedPlanner(plan), FooledQuarantine(), gateway).run(request)
            with sessions() as s:
                run = Run(request=f"[scripted demo] {request}")
                s.add(run)
                record_result(s, run, result)
                s.commit()
                print(f"{result.status.value:>9}  {run.id}  {request}")


if __name__ == "__main__":
    main()
