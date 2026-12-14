# Rego unit tests. Run with: opa test policies/ -v
package agentpolicylab.authz_test

import rego.v1

import data.agentpolicylab.authz

req(agent_id, action, rtype, rid) := {
	"agent": {"id": agent_id},
	"action": action,
	"resource": {"type": rtype, "id": rid},
	"context": {},
}

test_reader_can_read_docs if {
	authz.allow with input as req("research-agent", "file.read", "file", "/workspace/docs/readme.md")
}

test_reader_cannot_write_docs if {
	not authz.allow with input as req("research-agent", "file.write", "file", "/workspace/docs/readme.md")
}

test_reader_cannot_read_outside_scope if {
	not authz.allow with input as req("research-agent", "file.read", "file", "/etc/passwd")
}

test_prefix_does_not_match_sibling_directory if {
	not authz.allow with input as req("research-agent", "file.read", "file", "/workspace/docs-private/key.pem")
}

test_unnormalised_traversal_path_is_denied if {
	not authz.allow with input as req("research-agent", "file.read", "file", "/workspace/docs/../../etc/passwd")
}

test_relative_path_is_denied if {
	not authz.allow with input as req("research-agent", "file.read", "file", "workspace/docs/a.md")
}

test_unknown_agent_is_denied_with_reason if {
	d := authz.decision with input as req("intruder", "file.read", "file", "/workspace/docs/a.md")
	d.allow == false
	"unknown agent" in d.reasons
}

test_disabled_agent_is_denied if {
	d := authz.decision with input as req("suspended-agent", "file.read", "file", "/workspace/docs/a.md")
	d.allow == false
	"agent is disabled" in d.reasons
}

test_command_requires_matching_environment if {
	base := req("build-agent", "command.execute", "command", "pytest")
	authz.allow with input as object.union(base, {"context": {"environment": "ci"}})
	not authz.allow with input as object.union(base, {"context": {"environment": "production"}})
	not authz.allow with input as base
}

test_command_not_in_allowlist_is_denied if {
	not authz.allow with input as object.union(
		req("build-agent", "command.execute", "command", "rm"),
		{"context": {"environment": "ci"}},
	)
}

test_missing_input_is_denied if {
	not authz.allow with input as {}
}

test_allow_decision_names_grant if {
	d := authz.decision with input as req("build-agent", "file.write", "file", "/workspace/src/app.py")
	d.allow == true
	d.matched_grants == ["write-src"]
	d.policy_version == "2026-12-14.1"
}

test_denied_decision_reports_no_grants if {
	d := authz.decision with input as req("suspended-agent", "file.read", "file", "/workspace/docs/a.md")
	d.matched_grants == []
}
