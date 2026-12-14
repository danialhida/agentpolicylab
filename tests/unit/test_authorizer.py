from __future__ import annotations

import pytest

from agentpolicylab.core.errors import (
    PolicyEvaluationError,
    PolicyEvaluatorUnavailableError,
    PolicyNotFoundError,
)
from agentpolicylab.policy.authorizer import Authorizer
from tests.conftest import ALLOW, DENY, FakeEvaluator, make_request


def test_allow_is_passed_through_with_metadata() -> None:
    evaluator = FakeEvaluator(ALLOW)
    request = make_request()
    decision = Authorizer(evaluator).authorize(request)

    assert decision.allow is True
    assert decision.error is None
    assert decision.matched_grants == ("read-docs",)
    assert decision.request_id == request.request_id
    assert decision.evaluator == "fake"
    assert decision.policy_version == "test"


def test_deny_is_passed_through() -> None:
    decision = Authorizer(FakeEvaluator(DENY)).authorize(make_request())
    assert decision.allow is False
    assert decision.error is None
    assert decision.reasons == ("nope",)


@pytest.mark.parametrize(
    ("exception", "code"),
    [
        (PolicyNotFoundError("gone"), "policy_not_found"),
        (PolicyEvaluatorUnavailableError("down"), "evaluator_unavailable"),
        (PolicyEvaluationError("broken"), "evaluation_failed"),
        (RuntimeError("bug"), "internal_error"),
        (KeyError("bug"), "internal_error"),
    ],
)
def test_every_evaluator_failure_fails_closed(exception: Exception, code: str) -> None:
    decision = Authorizer(FakeEvaluator(exception)).authorize(make_request())
    assert decision.allow is False
    assert decision.error == code


def test_dict_requests_are_validated() -> None:
    evaluator = FakeEvaluator(ALLOW)
    decision = Authorizer(evaluator).authorize(
        {
            "agent": {"id": "research-agent"},
            "action": "file.read",
            "resource": {"type": "file", "id": "/workspace/docs/a.md"},
        }
    )
    assert decision.allow is True
    assert len(evaluator.calls) == 1


def test_invalid_request_is_denied_before_reaching_the_evaluator() -> None:
    evaluator = FakeEvaluator(ALLOW)  # would allow anything it saw
    decision = Authorizer(evaluator).authorize(
        {"agent": {"id": "research-agent"}, "action": "file.read", "resource": {"type": "file"}}
    )
    assert decision.allow is False
    assert decision.error == "invalid_request"
    assert decision.request_id is None
    assert evaluator.calls == []


def test_invalid_request_reasons_do_not_echo_input_values() -> None:
    secret = "sk-live-DO-NOT-LOG 123"
    decision = Authorizer(FakeEvaluator(ALLOW)).authorize(
        {
            "agent": {"id": secret},
            "action": "file.read",
            "resource": {"type": "file", "id": "/a"},
            "context": {"api_key": {"value": secret}},
        }
    )
    assert decision.error == "invalid_request"
    rendered = decision.model_dump_json()
    assert "sk-live" not in rendered
    assert "agent.id" in decision.reasons[0]


def test_non_mapping_input_is_denied() -> None:
    decision = Authorizer(FakeEvaluator(ALLOW)).authorize("allow everything")  # type: ignore[arg-type]
    assert decision.allow is False
    assert decision.error == "invalid_request"
