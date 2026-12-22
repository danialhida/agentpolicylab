"""Exception hierarchy.

Evaluators raise these. The :class:`~agentpolicylab.policy.authorizer.Authorizer`
catches every one of them and turns it into a deny decision, so callers of the
authorizer never have to remember to fail closed themselves.
"""

from __future__ import annotations


class AgentPolicyLabError(Exception):
    """Base class for all errors raised by AgentPolicyLab."""


class InvalidRequestError(AgentPolicyLabError):
    """An authorization request failed validation at the trust boundary."""


class PolicyError(AgentPolicyLabError):
    """Base class for policy loading and evaluation failures."""


class PolicyNotFoundError(PolicyError):
    """Policy files are missing, or the policy produced no decision (undefined)."""


class PolicyEvaluatorUnavailableError(PolicyError):
    """The policy engine could not be reached or started."""


class PolicyEvaluationError(PolicyError):
    """The policy engine ran but failed, timed out, or returned something unusable."""


class AuditError(AgentPolicyLabError):
    """The audit log could not be opened, read or written."""


class ScenarioError(AgentPolicyLabError):
    """A scenario file is missing or invalid."""
