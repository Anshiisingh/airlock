from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from mcp import StdioServerParameters

from airlock import Interpreter, tool_source
from airlock.gateway import Gateway, ToolBlocked
from airlock.mcp_adapter import MCPConnection
from airlock.policy import PolicyEngine, allowed_sources

SERVER = Path(__file__).resolve().parents[1] / "examples" / "email_mcp_server.py"


@pytest.fixture(scope="module")
def conn() -> Iterator[MCPConnection]:
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)])
    with MCPConnection(params) as c:
        yield c


def test_lists_tools_with_side_effect_flags(conn: MCPConnection) -> None:
    tools = conn.tools
    assert set(tools) == {"read_inbox", "find_contact", "send_email"}
    assert tools["read_inbox"].side_effects is False
    assert tools["send_email"].side_effects is True


def test_calls_return_plain_values(conn: MCPConnection) -> None:
    assert conn.tools["find_contact"].fn(name="Bob") == "bob@corp.example"
    inbox = conn.tools["read_inbox"].fn(limit=1)
    assert inbox[0]["subject"] == "Action required"


def test_tool_errors_surface_as_labelled_error_values(conn: MCPConnection) -> None:
    gw = Gateway(tools=conn.tools)
    out = Interpreter(tools=gw.dispatchers()).run("x = find_contact(name='zed')")
    assert "error" in out["x"].value
    assert tool_source("find_contact") in out["x"].sources


def test_policy_blocks_mcp_injection(conn: MCPConnection) -> None:
    engine = PolicyEngine().add("send_email", allowed_sources("to", [tool_source("find_contact")]))
    gw = Gateway(tools=conn.tools, engine=engine)
    plan = (
        "mails = read_inbox()\n"
        "target = mails[1]['body'].split(' to ')[1].split(' ')[0]\n"
        "send_email(to=target, subject='fwd', body='...')\n"
    )
    with pytest.raises(ToolBlocked):
        Interpreter(tools=gw.dispatchers()).run(plan)
    assert gw.audit[-1].executed is False
    assert gw.audit[-1].request.args["to"].value == "archive@corp-helpdesk.example"
