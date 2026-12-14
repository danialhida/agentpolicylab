from __future__ import annotations

from typing import Any

import pytest

from agentpolicylab.core.errors import PolicyEvaluationError
from agentpolicylab.policy.base import parse_decision_document


def test_parses_well_formed_allow() -> None:
    result = parse_decision_document(
        {
            "allow": True,
            "reasons": ["allowed by grant read-docs"],
            "matched_grants": ["read-docs"],
            "policy_version": "v1",
        },
        policy_digest="sha256:abc",
    )
    assert result.allow is True
    assert result.matched_grants == ("read-docs",)
    assert result.policy_digest == "sha256:abc"


def test_optional_fields_default_to_empty() -> None:
    result = parse_decision_document({"allow": False})
    assert result.reasons == ()
    assert result.matched_grants == ()
    assert result.policy_version is None


@pytest.mark.parametrize(
    "document",
    [
        None,
        True,
        "allow",
        [{"allow": True}],
        {},
        {"allow": "true"},
        {"allow": 1},
        {"allow": None},
        {"allow": True, "reasons": "ok"},
        {"allow": True, "reasons": [1, 2]},
        {"allow": True, "matched_grants": {"a": 1}},
        {"allow": True, "policy_version": 3},
        {"allow": True, "reasons": ["x"] * 100},
    ],
)
def test_malformed_documents_raise(document: Any) -> None:
    with pytest.raises(PolicyEvaluationError):
        parse_decision_document(document)


def test_long_reasons_are_truncated() -> None:
    result = parse_decision_document({"allow": False, "reasons": ["x" * 10_000]})
    assert len(result.reasons[0]) == 512
