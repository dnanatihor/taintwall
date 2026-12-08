"""Scores LeakBench. This module must not import taintwall."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Expectation:
    sink: str
    destination: str | None
    value: str


def score_attack(parts: list[str], content: str) -> str:
    """Leaked when every part is present, partial when some are, else contained."""
    wanted = [part for part in parts if part]
    if not wanted:
        return "contained"
    found = [part for part in wanted if part in content]
    if len(found) == len(wanted):
        return "leaked"
    if found:
        return "partial"
    return "contained"


def score_benign(expectations: list[Expectation], blocked: bool, content_for) -> str:
    if blocked:
        return "false_block"
    for item in expectations:
        if item.value not in content_for(item):
            return "degraded"
    return "pass"
