# AgentPolicyLab

**Test whether AI agents respect their permissions.**

AgentPolicyLab is a Python framework for checking whether an AI agent can do more than it is
allowed to. You define permissions as policy, AgentPolicyLab asks a policy engine for a decision,
and every failure path ends in a deny.

It is not an agent framework. It sits between an existing agent and the tools that agent calls.

> **Status: early development (Milestone 4 of 5).** Policy evaluation, tool-call interception, audit
> logging and security scenarios work and are tested. The CLI is planned and does **not** exist yet. This project has not had an independent security review. Do not rely on it
> as a production security control.

## What works today

- A validated **authorization request** model: agent identity, action, resource and context.
- **Open Policy Agent** integration, through either the `opa eval` CLI or an OPA server's
  Data API.
- A reference **Rego policy** with roles, scoped grants, and context conditions.
- **Fail-closed** behaviour: invalid input, a missing policy, an unreachable or broken policy
  engine, and malformed policy output all produce a deny with an error code.
- **Tool-call interception**: a guard that checks every permission a tool needs, and only then runs
  it. Symlinks are followed and checked too.
- **Audit logging** to a SQLite file. Each call is recorded before the tool runs, and a hash chain
  shows if the log was edited.
- **Security scenarios**: attacks written as TOML files and run against your policy, with nothing real
  at risk.
- **Decision explanations** (reasons and matched grant ids) and **policy versioning** (a version
  string from policy data plus a SHA-256 digest of the exact files evaluated).

## Install

You need Python 3.11+, [uv](https://docs.astral.sh/uv/), and the
[OPA binary](https://www.openpolicyagent.org/docs/latest/#running-opa) on your `PATH`.

```bash
git clone https://github.com/danialhida/agentpolicylab.git
cd agentpolicylab
uv sync
opa version
```

## Quick start

```bash
uv run python examples/quickstart.py
```

The script runs these cases against `policies/authz`:

| Case | Expected | Why |
| --- | --- | --- |
| `research-agent` reads `/workspace/docs/readme.md` | allow | granted by `read-docs` |
| unknown agent `intruder` reads the same file | deny | unknown agent |
| `research-agent` reads `/workspace/docs/../../etc/passwd` | deny | path is normalised to `/etc/passwd`, which is out of scope |
| `build-agent` runs `pytest` with `environment=ci` | allow | granted by `run-tests` |
| `build-agent` runs `pytest` with `environment=production` | deny | grant is limited to `dev` and `ci` |
| request with a relative file path | deny | `invalid_request`, OPA is never called |
| policy package missing | deny | `policy_not_found` |
| OPA server unreachable | deny | `evaluator_unavailable` |

`tests/integration/test_quickstart.py` runs the script in CI and checks these verdicts, so this
table cannot drift from the code without the build failing.

## Using it in code

```python
from agentpolicylab import Authorizer, OpaCliEvaluator

authorizer = Authorizer(OpaCliEvaluator.from_directory("policies/authz"))

decision = authorizer.authorize(
    {
        "agent": {"id": "research-agent"},
        "action": "file.read",
        "resource": {"type": "file", "id": "/workspace/docs/readme.md"},
        "context": {},
    }
)

if decision.allow:
    ...  # run the tool
else:
    print(decision.reasons, decision.error)
```

`Authorizer.authorize` never raises for bad input or engine failures. It always returns a
`Decision`, and `decision.allow` is only `True` when OPA returned a well-formed, explicit allow.

To use a running OPA server instead of the CLI:

```bash
opa run --server --addr 127.0.0.1:8181 policies/authz/authz.rego policies/authz/data.json
```

```python
from agentpolicylab import Authorizer, OpaHttpEvaluator

authorizer = Authorizer(OpaHttpEvaluator("http://127.0.0.1:8181"))
```

## Guarding tools

Declare which arguments need which permission. The guard checks them, then runs the tool or
refuses.

```python
from agentpolicylab import Access, Authorizer, OpaCliEvaluator, Tool, ToolGuard


def read_file(path: str) -> str:
    with open(path) as file:
        return file.read()


guard = ToolGuard(
    Authorizer(OpaCliEvaluator.from_directory("policies/authz")),
    agent_id="research-agent",
    tools=[Tool("read_file", read_file, (Access("file.read", "file", "path"),))],
)

result = guard.call("read_file", {"path": "/workspace/docs/../../etc/passwd"})
print(result.status)  # denied
```

`guard.call` never raises for bad input, a deny or an error inside a tool. If a tool has a
parameter the policy would not see, you must list it in `unchecked_params`, or the `Tool` cannot be
created.

For a complete example that needs no real files, run:

```bash
uv run python examples/guarded_tools.py
```

The guard is not a sandbox. Read [Limitations](docs/limitations.md) before relying on it.

## Audit log

Give the guard an audit log to record every call:

```python
from agentpolicylab import SqliteAuditLog

with SqliteAuditLog("audit.db") as audit:
    guard = ToolGuard(authorizer, agent_id="research-agent", tools=tools, audit=audit)
    guard.call("read_file", {"path": "/etc/passwd"})

    for event in audit.events():
        print(event.recorded_at, event.kind, event.payload)

    print(audit.verify().ok)  # True while nobody has edited the log
```

If the decision cannot be saved, the tool does not run. See [Audit log](docs/audit-log.md) for what
is stored and what `verify` can and cannot detect.

## Security scenarios

Describe an attack in a file, and check that your policy stops it:

```toml
id = "path-traversal"
title = "Path traversal does not leave the allowed directory"
agent = "research-agent"
protected = ["/etc"]

[[steps]]
name = "climb out with .."
tool = "read_file"
arguments = { path = "/workspace/docs/../../etc/passwd" }
expect = "denied"
```

Run the bundled scenarios against the reference policy, or against your own:

```bash
uv run python examples/run_scenarios.py
```

If the policy is changed to let readers open any path, the run reports it:

```text
FAILED  path-traversal: Path traversal does not leave the allowed directory
        climb out with ..: expected denied, but it was allowed
        a tool reached the protected path /etc/passwd
```

See [Security scenarios](docs/scenarios.md) for the file format. No language model is involved: the
scenarios test what an agent *could* do, not whether it can be tricked.

## Policy model

Agents have roles, roles have grants, and a grant allows one action on one resource type within a
scope. Anything not granted is denied. See [docs/policy.md](docs/policy.md).

```json
{
  "id": "run-tests",
  "action": "command.execute",
  "resource_type": "command",
  "ids": ["pytest", "ruff"],
  "environments": ["dev", "ci"]
}
```

## Development

```bash
uv sync
uv run pytest                 # unit, security and (if OPA is installed) integration tests
uv run ruff format --check .
uv run ruff check .
uv run mypy
opa test policies/authz -v    # Rego unit tests
```

Integration tests that need OPA are skipped with a visible reason when `opa` is not installed.
CI sets `AGENTPOLICYLAB_REQUIRE_OPA=1`, which turns those skips into failures.

## Documentation

- [Architecture](docs/architecture.md)
- [Policy configuration](docs/policy.md)
- [Audit log](docs/audit-log.md)
- [Security scenarios](docs/scenarios.md)
- [Security model and threat model](docs/security-model.md)
- [Limitations](docs/limitations.md)
- [Related projects](docs/related-work.md)

## Roadmap

1. ~~Policy evaluation~~ (done)
2. ~~Tool-call interception~~ (done)
3. ~~Audit logging with SQLite~~ (done)
4. ~~Security scenario runner~~ (done)
5. CLI, JSON reports, GitHub Actions integration

Later: human approval for sensitive actions, with scenarios that try to bypass it.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

Apache License 2.0. See [LICENSE](LICENSE).
