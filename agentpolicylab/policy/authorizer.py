"""The fail-closed entry point for authorization checks."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from pydantic import ValidationError

from agentpolicylab.core.errors import (
    PolicyEvaluationError,
    PolicyEvaluatorUnavailableError,
    PolicyNotFoundError,
)
from agentpolicylab.core.models import AuthorizationRequest, Decision
from agentpolicylab.policy.base import PolicyEvaluator

logger = logging.getLogger(__name__)

ERROR_INVALID_REQUEST = "invalid_request"
ERROR_POLICY_NOT_FOUND = "policy_not_found"
ERROR_EVALUATOR_UNAVAILABLE = "evaluator_unavailable"
ERROR_EVALUATION_FAILED = "evaluation_failed"
ERROR_INTERNAL = "internal_error"


class Authorizer:
    """Validate a request, ask the policy engine, and always return a :class:`Decision`.

    ``authorize`` never raises for bad input or engine failures. Every failure
    path produces ``allow=False`` with an ``error`` code, so a caller that only
    checks ``decision.allow`` is safe by construction.
    """

    def __init__(self, evaluator: PolicyEvaluator) -> None:
        self._evaluator = evaluator

    @property
    def evaluator(self) -> PolicyEvaluator:
        return self._evaluator

    def authorize(self, request: AuthorizationRequest | Mapping[str, Any]) -> Decision:
        if isinstance(request, AuthorizationRequest):
            validated = request
        else:
            try:
                validated = AuthorizationRequest.model_validate(request)
            except ValidationError as exc:
                return self._deny(ERROR_INVALID_REQUEST, _describe_validation_error(exc))

        try:
            result = self._evaluator.evaluate(validated)
        except PolicyNotFoundError as exc:
            return self._deny(ERROR_POLICY_NOT_FOUND, str(exc), validated.request_id)
        except PolicyEvaluatorUnavailableError as exc:
            return self._deny(ERROR_EVALUATOR_UNAVAILABLE, str(exc), validated.request_id)
        except PolicyEvaluationError as exc:
            return self._deny(ERROR_EVALUATION_FAILED, str(exc), validated.request_id)
        except Exception:
            # A bug in an evaluator must never turn into an allow.
            logger.exception("unexpected error in policy evaluator %s", self._evaluator.name)
            return self._deny(ERROR_INTERNAL, "unexpected evaluator error", validated.request_id)

        return Decision(
            allow=result.allow,
            reasons=result.reasons,
            matched_grants=result.matched_grants,
            request_id=validated.request_id,
            evaluator=self._evaluator.name,
            policy_version=result.policy_version,
            policy_digest=result.policy_digest,
        )

    def _deny(self, code: str, detail: str, request_id: str | None = None) -> Decision:
        return Decision(
            allow=False,
            reasons=(f"{code}: {detail}",),
            request_id=request_id,
            evaluator=self._evaluator.name,
            error=code,
        )


def _describe_validation_error(exc: ValidationError) -> str:
    # Report where and why validation failed, but never echo the input values:
    # they come from an untrusted agent and may contain secrets.
    parts = []
    for error in exc.errors(include_input=False, include_url=False, include_context=False):
        location = ".".join(str(part) for part in error["loc"]) or "request"
        parts.append(f"{location}: {error['msg']}")
    return "; ".join(parts)[:1000]
