"""Shared fixtures and helpers."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from agentpolicylab.core.models import AuthorizationRequest, ContextValue
from agentpolicylab.policy.base import EvaluationResult

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies" / "authz"

ALLOW = EvaluationResult(
    allow=True, reasons=("ok",), matched_grants=("read-docs",), policy_version="test"
)
DENY = EvaluationResult(allow=False, reasons=("nope",), matched_grants=(), policy_version="test")


class FakeEvaluator:
    """Return a fixed result, or raise a fixed exception, and record every request."""

    name = "fake"

    def __init__(self, outcome: EvaluationResult | Exception) -> None:
        self._outcome = outcome
        self.calls: list[AuthorizationRequest] = []

    def evaluate(self, request: AuthorizationRequest) -> EvaluationResult:
        self.calls.append(request)
        if isinstance(self._outcome, Exception):
            raise self._outcome
        return self._outcome


def make_request(
    *,
    agent_id: str = "research-agent",
    action: str = "file.read",
    resource_type: str = "file",
    resource_id: str = "/workspace/docs/readme.md",
    context: dict[str, ContextValue] | None = None,
) -> AuthorizationRequest:
    return AuthorizationRequest.model_validate(
        {
            "agent": {"id": agent_id},
            "action": action,
            "resource": {"type": resource_type, "id": resource_id},
            "context": context or {},
        }
    )


@pytest.fixture
def opa_binary() -> str:
    """Path to a real OPA. Skips when missing, unless CI says it is required."""
    binary = shutil.which("opa")
    if binary is None:
        message = "the opa binary is not on PATH"
        if os.environ.get("AGENTPOLICYLAB_REQUIRE_OPA") == "1":
            pytest.fail(message)
        pytest.skip(message)
    return binary
