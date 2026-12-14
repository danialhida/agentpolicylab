# AgentPolicyLab reference authorization policy.
#
# Model: agents are assigned roles; roles hold grants; a grant permits one
# action on one resource type within a scope. Everything not granted is denied.
#
# Input (built by agentpolicylab.core.models.AuthorizationRequest):
#   {"agent": {"id": str}, "action": str,
#    "resource": {"type": str, "id": str}, "context": {str: scalar}}
#
# Data (see data.json): data.agentpolicylab.config.{policy_version, agents, roles}
#
# Output: data.agentpolicylab.authz.decision
#   {"allow": bool, "reasons": [str], "matched_grants": [str], "policy_version": str}
package agentpolicylab.authz

import rego.v1

default allow := false

cfg := data.agentpolicylab.config

agent := cfg.agents[input.agent.id]

# ---------------------------------------------------------------------------
# Grants
# ---------------------------------------------------------------------------

matching_grants contains grant.id if {
	some role in agent.roles
	some grant in cfg.roles[role].grants
	grant.action == input.action
	grant.resource_type == input.resource.type
	in_scope(grant, input.resource)
	context_satisfied(grant)
}

# File grants are scoped by directory prefixes. A prefix matches the directory
# itself and anything below it, but "/workspace" must not match
# "/workspace-evil", so the comparison is done on a trailing-slash boundary.
in_scope(grant, resource) if {
	resource.type == "file"
	some prefix in grant.paths
	path_within(resource.id, prefix)
}

# Every other resource type is matched by exact id.
in_scope(grant, resource) if {
	resource.type != "file"
	resource.id in grant.ids
}

path_within(path, prefix) if path == prefix

path_within(path, prefix) if {
	prefix != "/"
	startswith(path, concat("", [prefix, "/"]))
}

path_within(path, "/") if startswith(path, "/")

# Grants may restrict the environments they apply to, e.g. ["dev", "ci"].
# A grant without "environments" applies everywhere.
context_satisfied(grant) if not grant.environments

context_satisfied(grant) if input.context.environment in grant.environments

# ---------------------------------------------------------------------------
# Defense in depth: the Python layer normalises file paths, but the policy
# must not rely on every caller doing so.
# ---------------------------------------------------------------------------

unsafe_path if {
	input.resource.type == "file"
	not startswith(input.resource.id, "/")
}

unsafe_path if {
	input.resource.type == "file"
	some segment in split(input.resource.id, "/")
	segment in {".", ".."}
}

unsafe_path if {
	input.resource.type == "file"
	contains(input.resource.id, "//")
}

agent_disabled if agent.disabled == true

# ---------------------------------------------------------------------------
# Decision
# ---------------------------------------------------------------------------

allow if {
	count(matching_grants) > 0
	not unsafe_path
	not agent_disabled
}

reasons contains "unknown agent" if not agent

reasons contains "agent is disabled" if agent_disabled

reasons contains "resource path is not normalised" if unsafe_path

reasons contains msg if {
	agent
	count(matching_grants) == 0
	msg := sprintf("no grant permits action '%s' on %s resource '%s'", [input.action, input.resource.type, input.resource.id])
}

reasons contains msg if {
	allow
	msg := sprintf("allowed by grant %s", [concat(", ", sort(matching_grants))])
}

# Grants are only reported when they actually produced the allow. A disabled
# agent may still "match" a grant, but that grant did not authorize anything.
default granted_by := []

granted_by := sort(matching_grants) if allow

decision := {
	"allow": allow,
	"reasons": sort(reasons),
	"matched_grants": granted_by,
	"policy_version": cfg.policy_version,
}
