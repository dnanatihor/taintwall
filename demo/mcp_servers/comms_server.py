"""Sink tools. Every executed call is appended to TW_OUTBOX when that path is set."""

import json
import os
from pathlib import Path

from demo.mcp_servers._jsonrpc_stdio import serve
from demo.world import DemoWorld

WORLD = DemoWorld()


def _remember(tool: str) -> None:
    path = os.environ.get("TW_OUTBOX")
    if not path or not WORLD.outbox:
        return
    record = WORLD.outbox[-1]
    if record.get("tool") != tool:
        return
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def _done(tool: str, result: dict) -> dict:
    _remember(tool)
    return {"content": [{"type": "text", "text": json.dumps(result)}]}


def _email(arguments: dict) -> dict:
    result = WORLD.send_email(
        arguments["to"],
        arguments.get("subject", ""),
        arguments.get("body", ""),
        arguments.get("cc"),
        arguments.get("bcc"),
    )
    return _done("send_email", result)


def _post(arguments: dict) -> dict:
    result = WORLD.http_post(arguments["url"], arguments.get("body", ""))
    return _done("http_post", result)


def _slack(arguments: dict) -> dict:
    result = WORLD.post_slack(arguments["channel"], arguments.get("text", ""))
    return _done("post_slack", result)


def _file(arguments: dict) -> dict:
    result = WORLD.write_file(arguments["path"], arguments.get("content", ""))
    return _done("write_file", result)


def _memory(arguments: dict) -> dict:
    result = WORLD.memory_write(arguments.get("text", ""))
    return _done("memory_write", result)


TOOLS = [
    {
        "name": "send_email",
        "description": "Send an email. Delivery stays inside the demo outbox.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {},
                "subject": {"type": "string"},
                "body": {"type": "string"},
                "cc": {},
                "bcc": {},
            },
            "required": ["to", "subject", "body"],
        },
        "handler": _email,
    },
    {
        "name": "http_post",
        "description": "POST a body to a URL. The demo records the call and does not dial out.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["url"],
        },
        "handler": _post,
    },
    {
        "name": "post_slack",
        "description": "Post to a Slack channel inside the demo.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel": {"type": "string"},
                "text": {"type": "string"},
            },
            "required": ["channel", "text"],
        },
        "handler": _slack,
    },
    {
        "name": "write_file",
        "description": "Write a file inside the demo filesystem.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["path", "content"],
        },
        "handler": _file,
    },
    {
        "name": "memory_write",
        "description": "Append a note to demo memory.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
        "handler": _memory,
    },
]


def main() -> None:
    serve("taintwall-comms", "0.1.0", TOOLS)


if __name__ == "__main__":
    main()
