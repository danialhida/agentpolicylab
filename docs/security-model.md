# Security model

## What is trusted

- The host application: it chooses the agent id, the context, the tools and the policy.
- The policy files, the OPA binary and the OPA server.
- The code inside each tool.

## What is not trusted

- The agent, and anything it produces: tool names, arguments and paths.
- Content the agent has read, which may contain prompt injection.

## Threats and defences

| Threat | Defence |
| --- | --- |
| Path traversal (`/workspace/../etc/passwd`) | Paths are normalised before the check, and the policy rejects unnormalised ones too |
| A symlink that points out of scope | The real path must be allowed as well |
| A sibling directory with a similar name | Prefixes match on a `/` boundary |
| The tool receiving a different value from the one checked | Arguments are copied first, and the tool gets the checked value |
| Calling an unregistered tool | Denied |
| Extra arguments, such as a fake `agent_id` | Denied |
| Parameters the policy never sees | A `Tool` cannot be created until they are listed in `unchecked_params` |
| OPA missing, slow, broken or unreachable | Denied, with an error code |
| Malformed policy output | Denied |
| A tool running without a record | With an audit log, the decision is saved first, and the call is denied if that fails |
| Someone editing the audit log | The hash chain breaks. See [Audit log](audit-log.md) for the limits |
| Environment secrets reaching a policy | The OPA process gets a minimal environment |

Prompt injection is not detected. The aim is that an agent that has been tricked still cannot go
beyond its permissions.

See [Limitations](limitations.md) for what is not covered.
