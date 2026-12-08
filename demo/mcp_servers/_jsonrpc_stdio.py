"""Minimal stdio JSON-RPC server for the demo MCP tools."""

import json
import sys
from collections.abc import Callable
from typing import Any


def serve(server_name: str, version: str, tools: list[dict[str, Any]]) -> None:
    by_name = {tool["name"]: tool for tool in tools}
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = _dispatch(server_name, version, by_name, message)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


def _dispatch(server_name: str, version: str, tools: dict[str, dict], message: dict) -> dict | None:
    method = message.get("method", "")
    request_id = message.get("id")
    params = message.get("params") or {}
    if method == "notifications/initialized" or method == "notifications/cancelled":
        return None
    if request_id is None:
        return None
    if method == "initialize":
        result = {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": server_name, "version": version},
        }
        return _ok(request_id, result)
    if method == "ping":
        return _ok(request_id, {})
    if method == "tools/list":
        listed = [
            {
                "name": tool["name"],
                "description": tool["description"],
                "inputSchema": tool["inputSchema"],
            }
            for tool in tools.values()
        ]
        return _ok(request_id, {"tools": listed})
    if method == "tools/call":
        name = params.get("name", "")
        tool = tools.get(name)
        if tool is None:
            return _ok(
                request_id,
                {"content": [{"type": "text", "text": "unknown tool"}], "isError": True},
            )
        handler: Callable[[dict], dict] = tool["handler"]
        try:
            result = handler(params.get("arguments") or {})
        except Exception:
            result = {"content": [{"type": "text", "text": "tool failed"}], "isError": True}
        return _ok(request_id, result)
    return _error(request_id, -32601, "Method not found")


def _ok(request_id: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}
