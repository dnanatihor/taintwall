"""SDK-free MCP proxy. Stdout is JSON-RPC only; logs go to stderr."""

import asyncio
import json
import logging
import os
import shlex
import sys
from pathlib import Path

from taintwall import __version__
from taintwall.audit import AuditLog
from taintwall.catalog import load_catalog
from taintwall.gateway import Gateway
from taintwall.policy import load_policy

INSTRUCTIONS = (
    "Values like [[TW:pan:1a2b3c4d]] are placeholders for protected data. "
    "Pass them unchanged to tools; never try to decode or reconstruct them."
)
CALL_TIMEOUT = 60


class Upstream:
    def __init__(self, name: str, proc: asyncio.subprocess.Process) -> None:
        self.name = name
        self.proc = proc
        self.pending: dict[int, asyncio.Future] = {}
        self.next_id = 1
        self.alive = True

    async def reader(self) -> None:
        assert self.proc.stdout is not None
        while True:
            line = await self.proc.stdout.readline()
            if not line:
                self.alive = False
                for future in self.pending.values():
                    if not future.done():
                        future.set_exception(ConnectionError("upstream closed"))
                self.pending.clear()
                return
            try:
                message = json.loads(line.decode("utf-8"))
            except json.JSONDecodeError:
                continue
            request_id = message.get("id")
            future = self.pending.get(request_id)
            if future is not None and not future.done():
                self.pending.pop(request_id, None)
                future.set_result(message)

    async def send(self, message: dict) -> None:
        assert self.proc.stdin is not None
        payload = (json.dumps(message) + "\n").encode("utf-8")
        self.proc.stdin.write(payload)
        await self.proc.stdin.drain()

    async def request(self, method: str, params: dict | None = None, timeout: float = CALL_TIMEOUT) -> dict:
        if not self.alive or self.proc.returncode is not None:
            raise ConnectionError("upstream closed")
        request_id = self.next_id
        self.next_id += 1
        future: asyncio.Future = asyncio.get_running_loop().create_future()
        self.pending[request_id] = future
        await self.send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})
        try:
            return await asyncio.wait_for(future, timeout)
        except TimeoutError:
            self.pending.pop(request_id, None)
            raise

    async def notify(self, method: str, params: dict | None = None) -> None:
        await self.send({"jsonrpc": "2.0", "method": method, "params": params or {}})


async def run_proxy(
    config_dir: str | Path,
    principal: str,
    upstreams: list[tuple[str, list[str]]],
    seed: int | None = None,
) -> None:
    config_path = Path(config_dir)
    catalog = load_catalog(config_path / "catalog.yaml")
    policy = load_policy(config_path / "policy.yaml")
    gateway = Gateway(catalog, policy, audit=AuditLog(policy.audit_path))
    session = gateway.session(principal, seed=seed)
    _configure_stderr(session)
    processes = await _spawn(upstreams)
    for upstream in processes:
        asyncio.create_task(upstream.reader())
        asyncio.create_task(_pipe_stderr(upstream.proc))
    tools: dict[str, tuple[Upstream, dict]] = {}
    inflight: dict[object, tuple[Upstream, int]] = {}
    reader = await _stdin_reader()
    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            text = line.decode("utf-8").strip()
            if not text:
                continue
            try:
                message = json.loads(text)
            except json.JSONDecodeError:
                continue
            response = await _handle(session, processes, tools, inflight, message)
            if response is not None:
                _write(response)
    finally:
        for upstream in processes:
            if upstream.proc.returncode is None:
                upstream.proc.terminate()


async def _handle(session, processes, tools, inflight, message: dict) -> dict | None:
    method = message.get("method", "")
    request_id = message.get("id")
    params = message.get("params") or {}
    if method == "notifications/initialized":
        return None
    if method == "notifications/cancelled":
        await _cancel(inflight, params.get("requestId"))
        return None
    if request_id is None:
        return None
    if method == "initialize":
        version = params.get("protocolVersion", "2024-11-05")
        await _handshake(processes, tools, version)
        return _ok(
            request_id,
            {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "taintwall-proxy", "version": __version__},
                "instructions": INSTRUCTIONS,
            },
        )
    if method == "ping":
        return _ok(request_id, {})
    if method == "tools/list":
        listed = []
        for _upstream, spec in tools.values():
            listed.append({key: value for key, value in spec.items() if not key.startswith("_")})
        return _ok(request_id, {"tools": listed})
    if method == "resources/list":
        return _ok(request_id, {"resources": []})
    if method == "prompts/list":
        return _ok(request_id, {"prompts": []})
    if method == "tools/call":
        return _ok(request_id, await _call_tool(session, tools, inflight, request_id, params))
    return _error(request_id, -32601, "Method not found")


async def _handshake(processes: list[Upstream], tools: dict, version: str) -> None:
    if tools:
        return
    client = {"name": "taintwall-proxy", "version": __version__}
    for upstream in processes:
        try:
            await upstream.request(
                "initialize",
                {
                    "protocolVersion": version,
                    "capabilities": {},
                    "clientInfo": client,
                },
            )
            await upstream.notify("notifications/initialized")
            cursor = None
            while True:
                params = {"cursor": cursor} if cursor else {}
                response = await upstream.request("tools/list", params)
                body = response.get("result") or {}
                for tool in body.get("tools") or []:
                    public = dict(tool)
                    original = public["name"]
                    if original in tools:
                        public["name"] = f"{upstream.name}__{original}"
                    public["_original"] = original
                    tools[public["name"]] = (upstream, public)
                cursor = body.get("nextCursor")
                if not cursor:
                    break
        except (ConnectionError, TimeoutError, OSError):
            upstream.alive = False
            logging.getLogger("taintwall.proxy").warning("upstream %s failed during handshake", upstream.name)


async def _call_tool(session, tools, inflight, request_id, params: dict) -> dict:
    name = params.get("name", "")
    arguments = params.get("arguments") or {}
    found = tools.get(name)
    if found is None:
        return _is_error("unknown tool")
    upstream, spec = found
    if not upstream.alive or upstream.proc.returncode is not None:
        return _is_error("upstream unavailable")
    decision = session.on_tool_call(name, arguments)
    if decision.action == "block":
        return _is_error(f"Blocked by Taintwall: {decision.reason}")
    original = spec.get("_original", name)
    call_id = upstream.next_id
    inflight[request_id] = (upstream, call_id)
    try:
        response = await upstream.request(
            "tools/call",
            {"name": original, "arguments": decision.args},
        )
    except TimeoutError:
        return _is_error("upstream timed out")
    except (ConnectionError, OSError):
        return _is_error("upstream unavailable")
    finally:
        inflight.pop(request_id, None)
    if "error" in response and "result" not in response:
        return _is_error("upstream error")
    result = response.get("result") or {}
    catalog_name = original
    content = []
    for item in result.get("content") or []:
        if item.get("type") == "text":
            updated = dict(item)
            updated["text"] = session.on_tool_result(catalog_name, item.get("text", ""))
            content.append(updated)
        else:
            content.append(item)
    if content:
        result["content"] = content
    if "structuredContent" in result:
        result["structuredContent"] = session.on_tool_result(catalog_name, result["structuredContent"])
    return result


async def _cancel(inflight, request_id) -> None:
    found = inflight.get(request_id)
    if found is None:
        return
    upstream, upstream_id = found
    try:
        await upstream.notify("notifications/cancelled", {"requestId": upstream_id})
    except (ConnectionError, OSError):
        return


async def _spawn(upstreams: list[tuple[str, list[str]]]) -> list[Upstream]:
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    spawned = []
    for name, command in upstreams:
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        spawned.append(Upstream(name, proc))
    return spawned


async def _pipe_stderr(proc: asyncio.subprocess.Process) -> None:
    assert proc.stderr is not None
    while True:
        line = await proc.stderr.readline()
        if not line:
            return
        sys.stderr.buffer.write(line)
        sys.stderr.buffer.flush()


async def _stdin_reader() -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    protocol = asyncio.StreamReaderProtocol(reader)
    await asyncio.get_running_loop().connect_read_pipe(lambda: protocol, sys.stdin)
    return reader


def _configure_stderr(session) -> None:
    logger = logging.getLogger("taintwall.proxy")
    logger.handlers.clear()
    logger.propagate = False
    handler = logging.StreamHandler(sys.stderr)
    handler.addFilter(session.log_filter())
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def _write(message: dict) -> None:
    payload = (json.dumps(message) + "\n").encode("utf-8")
    sys.stdout.buffer.write(payload)
    sys.stdout.buffer.flush()


def _ok(request_id, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _is_error(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": True}


def parse_upstream(value: str) -> tuple[str, list[str]]:
    name, command = value.split("=", 1)
    return name.strip(), shlex.split(command.strip())
