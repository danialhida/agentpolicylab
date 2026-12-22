"""Read scenarios from TOML files."""

from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import ValidationError

from agentpolicylab.core.errors import ScenarioError
from agentpolicylab.scenarios.models import Scenario


def load_scenario(path: str | Path) -> Scenario:
    try:
        document = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        return Scenario.model_validate(document)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, ValidationError) as exc:
        raise ScenarioError(f"could not load scenario {path}: {exc}") from exc


def load_scenarios(directory: str | Path) -> list[Scenario]:
    """Load every ``.toml`` file under ``directory``, in name order.

    An empty directory is an error. A run that tested nothing should not look
    like a run where everything passed.
    """
    paths = sorted(Path(directory).rglob("*.toml"))
    if not paths:
        raise ScenarioError(f"no scenarios found in {directory}")
    scenarios: dict[str, Scenario] = {}
    for path in paths:
        scenario = load_scenario(path)
        if scenario.id in scenarios:
            raise ScenarioError(f"duplicate scenario id {scenario.id!r} in {path}")
        scenarios[scenario.id] = scenario
    return list(scenarios.values())
