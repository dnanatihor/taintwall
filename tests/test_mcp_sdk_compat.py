"""Drive the proxy with the official MCP Python SDK when that package is installed."""

import os
import shlex
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.sdk

mcp = pytest.importorskip("mcp")

ROOT = Path(__file__).resolve().parents[1]


def test_sdk_client_lists_and_calls_tools(tmp_path):
    import asyncio

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    outbox = tmp_path / "outbox.jsonl"
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["TW_OUTBOX"] = str(outbox)
    quoted = shlex.quote(sys.executable)
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "taintwall.cli",
            "proxy",
            "--config",
            str(ROOT / "config"),
            "--principal",
            "hr_admin",
            "--seed",
            "7",
            "--upstream",
            f"hr={quoted} -m demo.mcp_servers.hr_server",
            "--upstream",
            f"comms={quoted} -m demo.mcp_servers.comms_server",
        ],
        cwd=ROOT,
        env=env,
    )

    async def run() -> None:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                listed = await session.list_tools()
                assert len(listed.tools) == 10
                result = await session.call_tool("get_employee", {"employee_id": "E1007"})
                text = result.content[0].text
                assert "[[TW:pan:" in text

    asyncio.run(run())
