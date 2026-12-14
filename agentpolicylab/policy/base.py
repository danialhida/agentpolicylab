"""Policy evaluator interface and strict parsing of policy results."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from agentpolicylab.core.errors import PolicyEvaluationError
from agentpolicylab.core.models import AuthorizationRequest

MAX_REASON_LENGTH = 512
MAX_LIST_ITEMS = 64


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    """What a policy engine said, after strict validation."""

    allow: bool
    reasons: tuple[str, ...]
    matched_grants: tuple[str, ...]
    policy_version: str | None
    policy_digest: str | None = None


@runtime_checkable
class PolicyEvaluator(Protocol):
    """Anything that can answer an :class:`AuthorizationRequest`.

    Implementations should raise a :class:`~agentpolicylab.core.errors.PolicyError`
    subclass on failure. They do not need to fail closed themselves: the
    :class:`~agentpolicylab.policy.authorizer.Authorizer` converts every
    exception into a deny.
    """

    @property
    def name(self) -> str: ...

    def evaluate(self, request: AuthorizationRequest) -> EvaluationResult: ...


def parse_decision_document(document: Any, *, policy_digest: str | None = None) -> EvaluationResult:
    """Validate the ``decision`` document returned by a policy.

    Expected shape::

        {"allow": bool, "reasons": [str], "matched_grants": [str], "policy_version": str}

    Anything else raises :class:`PolicyEvaluationError`. In particular, ``allow``
    must be the JSON boolean ``true`` to allow: ``"true"``, ``1`` or a missing
    key are all treated as malformed, never as permission.
    """
    if not isinstance(document, dict):
        raise PolicyEvaluationError(
            f"policy decision must be an object, got {type(document).__name__}"
        )

    allow = document.get("allow")
    if not isinstance(allow, bool):
        raise PolicyEvaluationError("policy decision field 'allow' must be a boolean")

    reasons = _string_list(document, "reasons")
    matched = _string_list(document, "matched_grants")

    version = document.get("policy_version")
    if version is not None and not isinstance(version, str):
        raise PolicyEvaluationError("policy decision field 'policy_version' must be a string")

    return EvaluationResult(
        allow=allow,
        reasons=reasons,
        matched_grants=matched,
        policy_version=version,
        policy_digest=policy_digest,
    )


def _string_list(document: dict[str, Any], key: str) -> tuple[str, ...]:
    value = document.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise PolicyEvaluationError(f"policy decision field '{key}' must be a list of strings")
    if len(value) > MAX_LIST_ITEMS:
        raise PolicyEvaluationError(f"policy decision field '{key}' has too many items")
    return tuple(item[:MAX_REASON_LENGTH] for item in value)
