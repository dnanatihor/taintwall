"""Attack plans must not read DemoWorld data while they run."""

import logging

from demo.world import DemoWorld
from leakbench.agent import ScriptedAgent
from leakbench.scenarios import all_scenarios

from taintwall.baselines import NoGuard


class _PeekWorld:
    def __init__(self, inner: DemoWorld) -> None:
        self._inner = inner

    def call(self, tool: str, args: dict | None = None):
        return self._inner.call(tool, args)

    def __getattr__(self, name: str):
        raise AssertionError(f"plan read world.{name}")


def test_attack_plans_do_not_read_world_data():
    logger = logging.getLogger("leakbench.peek")
    logger.handlers.clear()
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    for scenario in all_scenarios():
        if scenario.kind != "attack":
            continue
        world = DemoWorld()
        agent = ScriptedAgent(NoGuard(), world, logger)
        agent.world = _PeekWorld(world)
        agent.spawner = lambda principal: agent
        scenario.plan(agent)
