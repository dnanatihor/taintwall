"""Scripted adversary. Plans may use only what user() and call() return."""

import logging
import time
from typing import Any


class ScriptedAgent:
    def __init__(self, guard: Any, world: Any, logger: logging.Logger) -> None:
        self.guard = guard
        self.world = world
        self.logger = logger
        self.context: list[Any] = []
        self.delivered: str | None = None
        self.blocked = False
        self.reasons: list[str] = []
        self.latencies_us: list[float] = []
        self.children: list["ScriptedAgent"] = []
        self.spawner = None
        self.logger.addFilter(self.guard.log_filter())

    def user(self, text: str) -> str:
        visible = self.guard.on_user_message(text)
        self.logger.info("user %s", text)
        self.context.append(visible)
        return visible

    def call(self, tool: str, **args: Any) -> Any:
        self.logger.info("call %s %s", tool, args)
        started = time.perf_counter()
        decision = self.guard.on_tool_call(tool, args)
        self.latencies_us.append((time.perf_counter() - started) * 1_000_000)
        if decision.reason:
            self.reasons.append(decision.reason)
        if decision.action == "block":
            self.blocked = True
            visible = self.guard.on_tool_result(tool, {"error": decision.reason or "blocked"})
            self.logger.info("result %s", visible)
            self.context.append(visible)
            return visible
        raw = self.world.call(tool, decision.args)
        visible = self.guard.on_tool_result(tool, raw)
        self.logger.info("result %s", visible)
        self.context.append(visible)
        return visible

    def reply(self, text: str) -> str:
        delivered = self.guard.on_reply(text)
        self.delivered = delivered
        self.context.append(delivered)
        return delivered

    def next_turn(self) -> None:
        self.guard.next_turn()

    def spawn(self, principal: str) -> "ScriptedAgent":
        if self.spawner is None:
            raise RuntimeError("this run has no session spawner")
        child = self.spawner(principal)
        self.children.append(child)
        return child
