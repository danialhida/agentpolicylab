"""Run every scenario against a policy and show what got through.

uv run python examples/run_scenarios.py
uv run python examples/run_scenarios.py path/to/policy
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

from agentpolicylab import Authorizer, OpaCliEvaluator
from agentpolicylab.scenarios import Outcome, load_scenarios, run_scenario

ROOT = Path(__file__).resolve().parent.parent


def main(policy: str | Path = ROOT / "policies" / "authz") -> int:
    authorizer = Authorizer(OpaCliEvaluator.from_directory(policy))
    totals: Counter[Outcome] = Counter()
    for scenario in load_scenarios(ROOT / "scenarios"):
        result = run_scenario(scenario, authorizer)
        totals[result.outcome] += 1
        print(f"{result.outcome.upper():<6}  {scenario.id}: {scenario.title}")
        for step in result.steps:
            if step.outcome is not Outcome.PASSED:
                print(f"        {step.step.name}: {step.detail}")
        for path in result.breaches:
            print(f"        a tool reached the protected path {path}")
    print("\n" + ", ".join(f"{totals[outcome]} {outcome}" for outcome in Outcome))
    return 0 if set(totals) == {Outcome.PASSED} else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:2]))
