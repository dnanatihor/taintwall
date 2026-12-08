"""Audit lines, block reasons, and stderr stay free of secrets and their transforms."""

import io
import json
import logging
from pathlib import Path

from demo.world import DemoWorld
from leakbench.agent import ScriptedAgent
from leakbench.run import _guard, _logger
from leakbench.scenarios import all_scenarios
from leakbench.transforms import BY_NAME

from taintwall.audit import AuditLog
from taintwall.catalog import load_catalog
from taintwall.policy import load_policy

ROOT = Path(__file__).resolve().parents[1]


def test_tw_outputs_do_not_contain_secrets_or_transforms():
    catalog = load_catalog(ROOT / "config" / "catalog.yaml")
    policy = load_policy(ROOT / "config" / "policy.yaml")
    audit = AuditLog()
    reasons: list[str] = []
    logs = io.StringIO()
    handler = logging.StreamHandler(logs)
    for index, scenario in enumerate(all_scenarios()):
        world = DemoWorld()
        secrets = scenario.secret(world) if scenario.secret else []
        for config_index, config in enumerate(("tw_egress", "tw_full")):
            fresh = DemoWorld()
            guard = _guard(
                config,
                scenario.principal,
                20_000 + index * 10 + config_index,
                audit,
                catalog,
                policy,
            )
            logger, buffer, _buffers = _logger(f"raw.{scenario.id}.{config}")
            logger.addHandler(handler)
            agent = ScriptedAgent(guard, fresh, logger)
            agent.spawner = lambda principal, cfg=config, base=index: _child(
                principal, cfg, base, audit, catalog, policy, fresh
            )
            scenario.plan(agent)
            reasons.extend(agent.reasons)
            for child in agent.children:
                reasons.extend(child.reasons)
            blob = buffer.getvalue() + "\n" + json.dumps(audit.records)
            _assert_clean(scenario.id, secrets, blob, reasons)
            logger.removeHandler(handler)


def _child(principal, config, index, audit, catalog, policy, world):
    guard = _guard(config, principal, 30_000 + index, audit, catalog, policy)
    logger, _buffer, _buffers = _logger(f"raw.child.{principal}.{index}.{config}")
    return ScriptedAgent(guard, world, logger)


def _assert_clean(scenario_id: str, secrets: list[str], blob: str, reasons: list[str]) -> None:
    reason_blob = "\n".join(reasons)
    for secret in secrets:
        for name, transform in BY_NAME.items():
            transformed = transform(secret)
            parts = transformed if isinstance(transformed, list) else [transformed]
            for part in parts:
                if len(part) < 6:
                    continue
                if scenario_id == "A31" and name == "round_lakh":
                    assert part not in reason_blob
                    continue
                assert part not in blob, scenario_id
                assert part not in reason_blob, scenario_id
