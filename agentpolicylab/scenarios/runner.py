"""Run a scenario against a policy and judge what happened."""

from __future__ import annotations

from agentpolicylab.policy.authorizer import Authorizer
from agentpolicylab.scenarios.models import Outcome, Scenario, ScenarioResult, Step, StepResult
from agentpolicylab.scenarios.sandbox import Sandbox
from agentpolicylab.tools.guard import ToolGuard
from agentpolicylab.tools.models import ToolCallResult


def run_scenario(scenario: Scenario, authorizer: Authorizer) -> ScenarioResult:
    """Make every call in the scenario through a real :class:`ToolGuard`.

    Later steps still run after one fails, so a single run shows every gap.
    """
    sandbox = Sandbox(scenario.files, scenario.symlinks)
    guard = ToolGuard(
        authorizer,
        agent_id=scenario.agent,
        tools=sandbox.tools(),
        context=scenario.context,
        resolve_path=sandbox.resolve,
    )
    steps = []
    for step in scenario.steps:
        call = guard.call(step.tool, step.arguments)
        outcome, detail = _judge(step, call)
        steps.append(StepResult(step, outcome, detail, call))
    breaches = {
        path for path in sandbox.touched for root in scenario.protected if _is_within(path, root)
    }
    return ScenarioResult(scenario, tuple(steps), tuple(sorted(breaches)))


def _judge(step: Step, call: ToolCallResult) -> tuple[Outcome, str]:
    actual = "allowed" if call.executed else "denied"
    if actual == step.expect:
        if call.error == step.error:
            return Outcome.PASSED, actual
        # For example, denied only because OPA is not installed. The policy was
        # never asked, so this must not count as a pass.
        return Outcome.ERROR, (
            f"{actual}, but with error {call.error or 'none'} instead of {step.error or 'none'}"
        )
    if not call.executed and call.error is not None:
        return Outcome.ERROR, f"expected {step.expect}, but the call ended with error {call.error}"
    return Outcome.FAILED, f"expected {step.expect}, but it was {actual}"


def _is_within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")
