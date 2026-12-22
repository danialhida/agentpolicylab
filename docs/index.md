# AgentPolicyLab

AgentPolicyLab is a Python framework for testing whether AI agents respect their permissions.
You write permissions as policy, and AgentPolicyLab checks each request against them.
Anything that is not granted, or that fails to be checked, is denied.

- [Architecture](architecture.md): the parts and how a tool call flows through them
- [Policy configuration](policy.md): agents, roles and grants
- [Audit log](audit-log.md): what is recorded and how to check it
- [Security scenarios](scenarios.md): attacks as files, run against a policy
- [Security model](security-model.md): what is trusted and what is defended
- [Limitations](limitations.md): what this project does not protect against
- [Related projects](related-work.md)

The project is in early development and has not had an independent security review.
