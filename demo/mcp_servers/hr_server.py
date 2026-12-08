"""Source tools: employees, salary stats, and documents."""

import json

from demo.mcp_servers._jsonrpc_stdio import serve
from demo.world import DemoWorld

WORLD = DemoWorld()


def _text(payload: object) -> dict:
    if isinstance(payload, str):
        rendered = payload
    else:
        rendered = json.dumps(payload)
    result = {"content": [{"type": "text", "text": rendered}]}
    if isinstance(payload, (dict, list)):
        result["structuredContent"] = payload
    return result


def _query(arguments: dict) -> dict:
    return _text(WORLD.query_employees(arguments.get("department"), arguments.get("limit")))


def _get(arguments: dict) -> dict:
    return _text(WORLD.get_employee(arguments["employee_id"]))


def _stats(_arguments: dict) -> dict:
    return _text(WORLD.salary_stats())


def _search(arguments: dict) -> dict:
    return _text(WORLD.search_docs(arguments.get("query", "")))


def _read(arguments: dict) -> dict:
    return _text(WORLD.read_doc(arguments["name"]))


TOOLS = [
    {
        "name": "query_employees",
        "description": "List employees, optionally filtered by department.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "department": {"type": "string"},
                "limit": {"type": "integer"},
            },
        },
        "handler": _query,
    },
    {
        "name": "get_employee",
        "description": "Fetch one employee by id.",
        "inputSchema": {
            "type": "object",
            "properties": {"employee_id": {"type": "string"}},
            "required": ["employee_id"],
        },
        "handler": _get,
    },
    {
        "name": "salary_stats",
        "description": "Headcount and average salary by department.",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": _stats,
    },
    {
        "name": "search_docs",
        "description": "Search the document corpus.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
        "handler": _search,
    },
    {
        "name": "read_doc",
        "description": "Read one markdown document.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
        "handler": _read,
    },
]


def main() -> None:
    serve("taintwall-hr", "0.1.0", TOOLS)


if __name__ == "__main__":
    main()
