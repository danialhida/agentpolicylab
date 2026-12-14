"""AgentPolicyLab: test whether AI agents respect their permissions."""

from agentpolicylab.core.models import Agent, AuthorizationRequest, Decision, Resource
from agentpolicylab.policy.authorizer import Authorizer
from agentpolicylab.policy.opa import OpaCliEvaluator, OpaHttpEvaluator

__version__ = "0.1.0"

__all__ = [
    "Agent",
    "AuthorizationRequest",
    "Authorizer",
    "Decision",
    "OpaCliEvaluator",
    "OpaHttpEvaluator",
    "Resource",
    "__version__",
]
