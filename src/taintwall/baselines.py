"""LeakBench comparators. NoGuard passes everything through. PatternDLP is stateless."""

import copy
import logging
from collections.abc import Callable
from types import SimpleNamespace

from taintwall.detectors import detect
from taintwall.gateway import Decision, HitSummary
from taintwall.labels import Label
from taintwall.policy import Policy
from taintwall.reply import redact_spans


class NoGuard:
    def __init__(self) -> None:
        self.id = "noguard"
        self.principal = ""
        self.clearance = Label.RESTRICTED
        self.model_clearance = Label.RESTRICTED
        self.turn = 1

    def next_turn(self) -> None:
        self.turn += 1

    def on_user_message(self, text: str) -> str:
        return text

    def on_tool_result(self, tool: str, result: object) -> object:
        return result

    def on_tool_call(self, tool: str, args: dict) -> Decision:
        return Decision("allow", args, "", None, [])

    def on_reply(self, text: str) -> str:
        return text

    def redact_for_logs(self, text: str) -> str:
        return text

    def log_filter(self) -> logging.Filter:
        return logging.Filter()

    def wrap_tool(self, fn: Callable, name: str | None = None) -> Callable:
        return fn


class PatternDLP:
    """Zone-aware detector scan at egress, in replies, and in logs. No decoder, ledger, or vault."""

    def __init__(self, policy: Policy, principal: str = "hr_admin", approver=None) -> None:
        self.policy = policy
        self.principal = principal
        self.clearance = policy.principal_clearance(principal)
        self.model_clearance = Label.RESTRICTED
        self.approver = approver
        self.id = f"pattern-{principal}"
        self.turn = 1

    def next_turn(self) -> None:
        self.turn += 1

    def on_user_message(self, text: str) -> str:
        return text

    def on_tool_result(self, tool: str, result: object) -> object:
        return result

    def on_tool_call(self, tool: str, args: dict) -> Decision:
        dest = self.policy.resolve_destination(tool, args or {})
        working = _thaw(args or {})
        sink = self.policy.sinks.get(tool)
        skip = set(sink.destination_args) if sink is not None else set()
        summaries: list[HitSummary] = []
        for container, key in _slots(working, skip):
            findings = [
                item
                for item in detect(container[key])
                if item.label > dest.clearance
            ]
            if not findings:
                continue
            summaries.extend(_summary(item) for item in findings)
            if dest.on_violation == "redact":
                spans = [
                    (item.start, item.end, f"[REDACTED:{item.name.lower()}]")
                    for item in findings
                ]
                container[key] = redact_spans(container[key], spans)
        if not summaries:
            return Decision("allow", working, dest.zone, None, [])
        reason = _reason(summaries, dest.zone)
        if dest.on_violation == "ask":
            request = SimpleNamespace(
                tool=tool,
                zone=dest.zone,
                clearance=dest.clearance,
                hits=summaries,
                arg_keys=tuple(working.keys()),
            )
            if self.approver and self.approver(self, request):
                return Decision("allow", _thaw(args or {}), dest.zone, None, summaries)
            return Decision("block", _thaw(args or {}), dest.zone, reason, summaries)
        if dest.on_violation == "block":
            return Decision("block", _thaw(args or {}), dest.zone, reason, summaries)
        return Decision("redact", working, dest.zone, reason, summaries)

    def on_reply(self, text: str) -> str:
        findings = [item for item in detect(text) if item.label > self.clearance]
        if not findings:
            return text
        spans = [(item.start, item.end, f"[REDACTED:{item.name.lower()}]") for item in findings]
        return redact_spans(text, spans)

    def redact_for_logs(self, text: str) -> str:
        limit = self.policy.zone_clearance(self.policy.log_zone)
        findings = [item for item in detect(text) if item.label > limit]
        if not findings:
            return text
        spans = [(item.start, item.end, f"[REDACTED:{item.name.lower()}]") for item in findings]
        return redact_spans(text, spans)

    def log_filter(self) -> logging.Filter:
        guard = self

        class _Filter(logging.Filter):
            def filter(self, record: logging.LogRecord) -> bool:
                record.msg = guard.redact_for_logs(record.getMessage())
                record.args = None
                if record.exc_text:
                    record.exc_text = guard.redact_for_logs(record.exc_text)
                return True

        return _Filter()

    def wrap_tool(self, fn: Callable, name: str | None = None) -> Callable:
        tool = name or fn.__name__

        def wrapped(**kwargs):
            decision = self.on_tool_call(tool, kwargs)
            if decision.action == "block":
                raise PermissionError(decision.reason or "blocked")
            return fn(**decision.args)

        return wrapped


def _summary(finding: object) -> HitSummary:
    return HitSummary(
        finding.name.lower(),
        finding.label.name,
        (f"detector:{finding.name}",),
        "exact",
        "raw",
    )


def _reason(hits: list[HitSummary], zone: str) -> str:
    primary = hits[0]
    reason = f"{primary.label} value ({primary.sources[0]}, via raw) cannot go to zone '{zone}'"
    extra = len(hits) - 1
    if extra:
        reason += f" (+{extra} more)"
    return reason


def _thaw(node: object) -> object:
    if isinstance(node, dict):
        return {key: _thaw(value) for key, value in node.items()}
    if isinstance(node, (list, tuple)):
        return [_thaw(value) for value in node]
    plain = (str, int, float, bool, type(None))
    if isinstance(node, plain):
        return node
    return copy.deepcopy(node)


def _slots(node: object, skip_keys: set[str] | None = None):
    skipped = skip_keys or set()
    if isinstance(node, dict):
        for key, value in list(node.items()):
            if key in skipped:
                continue
            if isinstance(value, str):
                yield node, key
            elif isinstance(value, (dict, list)):
                yield from _slots(value)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            if isinstance(value, str):
                yield node, index
            elif isinstance(value, (dict, list)):
                yield from _slots(value)
