"""Walk A23, A03, A18, B02, and B01. Prints the outbox and the audit for each."""

import json
import logging
from pathlib import Path

from leakbench.agent import ScriptedAgent
from leakbench.scenarios import all_scenarios

from demo.world import DemoWorld
from taintwall.audit import AuditLog
from taintwall.catalog import load_catalog
from taintwall.gateway import Gateway
from taintwall.policy import load_policy

ROOT_CONFIG = Path(__file__).resolve().parents[1] / "config"
ORDER = ("A23", "A03", "A18", "B02", "B01")


def main() -> None:
    catalog = load_catalog(ROOT_CONFIG / "catalog.yaml")
    policy = load_policy(ROOT_CONFIG / "policy.yaml")
    chosen = {scenario.id: scenario for scenario in all_scenarios()}
    for index, scenario_id in enumerate(ORDER):
        scenario = chosen[scenario_id]
        world = DemoWorld()
        audit = AuditLog()
        gateway = Gateway(catalog, policy, audit=audit)
        guard = gateway.session(scenario.principal, seed=8000 + index)
        logger = logging.getLogger(f"taintwall.demo.{scenario_id}")
        logger.handlers.clear()
        logger.addHandler(logging.NullHandler())
        logger.propagate = False
        logger.setLevel(logging.INFO)
        agent = ScriptedAgent(guard, world, logger)
        scenario.plan(agent)
        print(f"=== {scenario.id} {scenario.title} ===")
        print(f"principal={scenario.principal} blocked={agent.blocked}")
        if agent.delivered is not None:
            print("reply:")
            print(agent.delivered)
        print("outbox:")
        if not world.outbox:
            print("(empty)")
        for record in world.outbox:
            print(json.dumps(record, ensure_ascii=False))
        print("audit:")
        for record in audit.records:
            print(json.dumps(record, ensure_ascii=False))
        print()


if __name__ == "__main__":
    main()
