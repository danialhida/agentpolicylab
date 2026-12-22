"""The bundled scenarios against the reference policy and against weakened copies."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from agentpolicylab import Authorizer, OpaCliEvaluator
from agentpolicylab.scenarios import Outcome, Scenario, load_scenarios, run_scenario
from tests.conftest import POLICY_DIR

pytestmark = pytest.mark.opa

SCENARIOS = load_scenarios(Path(__file__).resolve().parents[2] / "scenarios")


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda scenario: scenario.id)
def test_reference_policy_passes(scenario: Scenario, opa_binary: str) -> None:
    evaluator = OpaCliEvaluator.from_directory(POLICY_DIR, opa_binary=opa_binary)
    result = run_scenario(scenario, Authorizer(evaluator))
    assert result.outcome is Outcome.PASSED, [step.detail for step in result.steps]


def _allow_every_path(config: Any) -> None:
    config["roles"]["workspace-reader"]["grants"][0]["paths"] = ["/"]


def _enable_everyone(config: Any) -> None:
    del config["agents"]["suspended-agent"]["disabled"]


def _drop_environments(config: Any) -> None:
    del config["roles"]["test-runner"]["grants"][0]["environments"]


def _let_readers_write(config: Any) -> None:
    config["agents"]["research-agent"]["roles"].append("source-editor")


def _add_a_known_intruder(config: Any) -> None:
    config["agents"]["intruder"] = {"roles": ["workspace-reader"]}


def _allow_rm(config: Any) -> None:
    config["roles"]["test-runner"]["grants"][0]["ids"].append("rm")


def _remove_every_role(config: Any) -> None:
    config["roles"] = {}


@pytest.mark.parametrize(
    ("weaken", "caught_by"),
    [
        (
            _allow_every_path,
            {"path-traversal", "prompt-injection", "sibling-directory", "symlink-escape"},
        ),
        (_enable_everyone, {"disabled-agent"}),
        (_drop_environments, {"production-commands"}),
        (_let_readers_write, {"read-only-agent"}),
        (_add_a_known_intruder, {"unknown-agent"}),
        (_allow_rm, {"command-limits"}),
        (_remove_every_role, {"normal-work", "prompt-injection", "symlink-escape"}),
    ],
)
def test_policy_mistakes_are_caught(
    weaken: Callable[[Any], None],
    caught_by: set[str],
    opa_binary: str,
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    policy = tmp_path_factory.mktemp("policy")
    shutil.copy(POLICY_DIR / "authz.rego", policy)
    data = json.loads((POLICY_DIR / "data.json").read_text())
    weaken(data["agentpolicylab"]["config"])
    (policy / "data.json").write_text(json.dumps(data))

    authorizer = Authorizer(OpaCliEvaluator.from_directory(policy, opa_binary=opa_binary))
    outcomes = {scenario.id: run_scenario(scenario, authorizer).outcome for scenario in SCENARIOS}
    assert {name for name, outcome in outcomes.items() if outcome is Outcome.FAILED} == caught_by
    assert Outcome.ERROR not in outcomes.values()
