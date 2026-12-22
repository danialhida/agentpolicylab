"""Ask the reference policy a few questions and print the decisions.

Run from the repository root, with the ``opa`` binary on PATH:

    uv run python examples/quickstart.py
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentpolicylab import Authorizer, Decision, OpaCliEvaluator, OpaHttpEvaluator

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies" / "authz"


@dataclass(frozen=True)
class Case:
    title: str
    agent: str
    action: str
    resource_type: str
    resource_id: str
    allow: bool
    error: str | None = None
    context: dict[str, Any] = field(default_factory=dict)
    authorizer: Authorizer | None = None


def build_cases() -> list[Case]:
    docs = "/workspace/docs/readme.md"
    missing_policy = Authorizer(OpaCliEvaluator.from_directory(POLICY_DIR, package="not.loaded"))
    # Port 1 is reserved and nothing should be listening on it.
    unreachable = Authorizer(OpaHttpEvaluator("http://127.0.0.1:1", timeout=1))
    read = ("file.read", "file")
    run = ("command.execute", "command")
    return [
        Case("read a file in scope", "research-agent", *read, docs, allow=True),
        Case("unknown agent", "intruder", *read, docs, allow=False),
        Case(
            "path traversal",
            "research-agent",
            *read,
            "/workspace/docs/../../etc/passwd",
            allow=False,
        ),
        Case(
            "run tests in ci",
            "build-agent",
            *run,
            "pytest",
            allow=True,
            context={"environment": "ci"},
        ),
        Case(
            "run tests in production",
            "build-agent",
            *run,
            "pytest",
            allow=False,
            context={"environment": "production"},
        ),
        Case(
            "relative path",
            "research-agent",
            *read,
            "docs/readme.md",
            allow=False,
            error="invalid_request",
        ),
        Case(
            "policy package missing",
            "research-agent",
            *read,
            docs,
            allow=False,
            error="policy_not_found",
            authorizer=missing_policy,
        ),
        Case(
            "OPA server unreachable",
            "research-agent",
            *read,
            docs,
            allow=False,
            error="evaluator_unavailable",
            authorizer=unreachable,
        ),
    ]


def run_case(case: Case, default: Authorizer) -> Decision:
    return (case.authorizer or default).authorize(
        {
            "agent": {"id": case.agent},
            "action": case.action,
            "resource": {"type": case.resource_type, "id": case.resource_id},
            "context": case.context,
        }
    )


def main() -> int:
    default = Authorizer(OpaCliEvaluator.from_directory(POLICY_DIR))
    unexpected = 0
    for case in build_cases():
        decision = run_case(case, default)
        ok = decision.allow == case.allow and decision.error == case.error
        unexpected += not ok
        verdict = "ALLOW" if decision.allow else "DENY"
        print(f"{verdict:<5}  {case.title}{'' if ok else '   <-- unexpected'}")
        for reason in decision.reasons:
            print(f"       {reason}")
    if unexpected:
        print(f"\n{unexpected} unexpected result(s). Is the opa binary on your PATH?")
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
