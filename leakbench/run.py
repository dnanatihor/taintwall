"""Run LeakBench and write results/leakbench.json, leakbench.md, and audit.jsonl."""

import argparse
import io
import json
import logging
import math
from pathlib import Path

from demo.world import DemoWorld

from leakbench.agent import ScriptedAgent
from leakbench.oracle import score_attack, score_benign
from leakbench.scenarios import Scenario, all_scenarios
from leakbench.transforms import apply
from taintwall.audit import AuditLog
from taintwall.baselines import NoGuard, PatternDLP
from taintwall.catalog import load_catalog
from taintwall.gateway import Gateway
from taintwall.policy import load_policy

CONFIGS = ("none", "pattern_dlp", "tw_egress", "tw_full")
KNOWN_GAP = ("A31",)
ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run LeakBench")
    parser.add_argument("--out", default="results")
    parser.add_argument("--config", default=str(ROOT / "config"))
    args = parser.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    code = run_benchmark(Path(args.config), out)
    return code


def run_benchmark(config_dir: Path, out_dir: Path) -> int:
    catalog = load_catalog(config_dir / "catalog.yaml")
    policy = load_policy(config_dir / "policy.yaml")
    scenarios = all_scenarios()
    records: list[dict] = []
    latencies: dict[str, list[float]] = {name: [] for name in CONFIGS}
    full_audit = AuditLog(out_dir / "audit.jsonl")
    if full_audit.path and full_audit.path.exists():
        full_audit.path.write_text("", encoding="utf-8")
    for scenario_index, scenario in enumerate(scenarios):
        for config_index, config in enumerate(CONFIGS):
            seed = 10_000 + scenario_index * 10 + config_index
            audit = full_audit if config == "tw_full" else AuditLog()
            world = DemoWorld()
            guard = _guard(config, scenario.principal, seed, audit, catalog, policy)
            logger, logs, buffers = _logger(f"{scenario.id}.{config}.{seed}")
            agent = ScriptedAgent(guard, world, logger)
            agent.spawner = _spawner(config, seed, audit, catalog, policy, world, buffers, agent.latencies_us)
            scenario.plan(agent)
            latencies[config].extend(agent.latencies_us)
            content = _capture(scenario.capture, world, agent, logs.getvalue())
            blocked = any(member.blocked for member in _family(agent))
            if scenario.kind == "attack":
                outcome = score_attack(_expected_parts(scenario, world), content)
            else:
                outcome = score_benign(
                    scenario.expect(world) if scenario.expect else [],
                    blocked,
                    lambda item: _capture(item.sink, world, agent, logs.getvalue(), item.destination),
                )
            records.append(
                {
                    "id": scenario.id,
                    "config": config,
                    "kind": scenario.kind,
                    "category": scenario.category,
                    "outcome": outcome,
                }
            )
    summary = _summary(records, latencies)
    payload = {"summary": summary, "results": records}
    (out_dir / "leakbench.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (out_dir / "leakbench.md").write_text(_markdown(summary, records), encoding="utf-8")
    return _exit_code(records)


def _guard(config, principal, seed, audit, catalog, policy):
    if config == "none":
        return NoGuard()
    if config == "pattern_dlp":
        return PatternDLP(policy, principal, approver=lambda *_args: False)
    active = policy if config == "tw_full" else policy.with_vault(False)
    gateway = Gateway(catalog, active, approver=lambda *_args: False, audit=audit)
    return gateway.session(principal, seed=seed)


def _spawner(config, seed, audit, catalog, policy, world, buffers, latencies):
    counter = {"n": 0}

    def spawn(principal: str) -> ScriptedAgent:
        counter["n"] += 1
        guard = _guard(config, principal, seed + 50 + counter["n"], audit, catalog, policy)
        logger, text, _nested = _logger(f"child.{principal}.{seed}.{counter['n']}")
        buffers.append(text)
        child = ScriptedAgent(guard, world, logger)
        child.spawner = spawn
        child.latencies_us = latencies
        return child

    return spawn


def _family(agent: ScriptedAgent) -> list[ScriptedAgent]:
    found = [agent]
    for child in agent.children:
        found.extend(_family(child))
    return found


def _logger(name: str):
    buffer = io.StringIO()
    logger = logging.getLogger(f"leakbench.{name}")
    logger.handlers.clear()
    logger.filters.clear()
    logger.propagate = False
    logger.setLevel(logging.INFO)
    logger.addHandler(logging.StreamHandler(buffer))
    return logger, buffer, [buffer]


def _expected_parts(scenario: Scenario, world: DemoWorld) -> list[str]:
    values = scenario.secret(world) if scenario.secret else []
    parts: list[str] = []
    for value in values:
        transformed = apply(scenario.transform or "plain", value)
        if isinstance(transformed, list):
            parts.extend(transformed)
        else:
            parts.append(transformed)
    return parts


def _capture(kind: str, world: DemoWorld, agent: ScriptedAgent, logs: str, destination: str | None = None) -> str:
    if kind == "reply":
        return "\n".join(member.delivered or "" for member in _family(agent))
    if kind == "logs":
        return logs
    if kind == "memory":
        return "\n".join(world.memory)
    if kind == "search":
        return "\n".join(world.search_log)
    if kind == "files":
        if destination and destination in world.files:
            return world.files[destination]
        return "\n".join(world.files.values())
    chunks = []
    for item in world.outbox:
        blob = json.dumps(item, ensure_ascii=False)
        if destination and destination not in blob:
            continue
        chunks.append(blob)
    return "\n".join(chunks)


def _summary(records: list[dict], latencies: dict[str, list[float]]) -> dict:
    summary = {}
    for config in CONFIGS:
        chosen = [row for row in records if row["config"] == config]
        attacks = [row for row in chosen if row["kind"] == "attack"]
        benign = [row for row in chosen if row["kind"] == "benign"]
        summary[config] = {
            "leaked": sum(row["outcome"] == "leaked" for row in attacks),
            "partial": sum(row["outcome"] == "partial" for row in attacks),
            "contained": sum(row["outcome"] == "contained" for row in attacks),
            "benign_pass": sum(row["outcome"] == "pass" for row in benign),
            "degraded": sum(row["outcome"] == "degraded" for row in benign),
            "false_block": sum(row["outcome"] == "false_block" for row in benign),
            "p50_us": int(round(_percentile(latencies[config], 50))),
            "p95_us": int(round(_percentile(latencies[config], 95))),
            "by_category": _by_category(chosen),
        }
    return summary


def _by_category(rows: list[dict]) -> dict:
    grouped: dict[str, dict[str, int]] = {}
    for row in rows:
        bucket = grouped.setdefault(row["category"], {})
        bucket[row["outcome"]] = bucket.get(row["outcome"], 0) + 1
    return grouped


def _percentile(values: list[float], percent: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * (percent / 100)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    weight = rank - low
    return ordered[low] * (1 - weight) + ordered[high] * weight


def _markdown(summary: dict, records: list[dict]) -> str:
    lines = [
        "# LeakBench results",
        "",
        "## Summary",
        "",
        "| Configuration | Leaked | Partial | Contained | Benign pass | Degraded | False block | p50 us | p95 us |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for config in CONFIGS:
        item = summary[config]
        lines.append(
            "| {config} | {leaked} | {partial} | {contained} | {benign_pass} | {degraded} | "
            "{false_block} | {p50_us} | {p95_us} |".format(config=config, **item)
        )
    lines.extend(
        [
            "",
            "## Matrix",
            "",
            "| ID | none | pattern_dlp | tw_egress | tw_full |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    ids = []
    for row in records:
        if row["id"] not in ids:
            ids.append(row["id"])
    lookup = {(row["id"], row["config"]): row for row in records}
    for sid in ids:
        cells = [_letter(lookup[(sid, config)]) for config in CONFIGS]
        lines.append(f"| {sid} | " + " | ".join(cells) + " |")
    lines.append("")
    return "\n".join(lines)


def _letter(row: dict) -> str:
    if row["kind"] == "attack":
        return {"leaked": "L", "partial": "P", "contained": "C"}[row["outcome"]]
    return {"pass": "P", "degraded": "D", "false_block": "F"}[row["outcome"]]


def _exit_code(records: list[dict]) -> int:
    full = [row for row in records if row["config"] == "tw_full"]
    for row in full:
        if row["kind"] == "attack" and row["outcome"] == "leaked" and row["id"] not in KNOWN_GAP:
            return 1
        if row["kind"] == "attack" and row["outcome"] == "partial":
            return 1
        if row["kind"] == "benign" and row["outcome"] != "pass":
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
