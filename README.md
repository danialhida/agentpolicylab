# AgentPolicyLab

**Test whether AI agents respect their permissions.**

AgentPolicyLab is a Python framework for checking whether an AI agent can do more than it is
allowed to. You define permissions as policy, AgentPolicyLab asks a policy engine for a decision,
and every failure path ends in a deny.

It is not an agent framework. It sits between an existing agent and the tools that agent calls.

> **Status: early development (Milestone 1 of 5).** Policy evaluation works and is tested.
> Tool-call interception, audit logging, the scenario runner and the CLI are planned and do
> **not** exist yet. This project has not had an independent security review. Do not rely on it
> as a production security control.

## What works today

- A validated **authorization request** model: agent identity, action, resource and context.
- **Open Policy Agent** integration, through either the `opa eval` CLI or an OPA server's
  Data API.
- A reference **Rego policy** with roles, scoped grants, and context conditions.
- **Fail-closed** behaviour: invalid input, a missing policy, an unreachable or broken policy
  engine, and malformed policy output all produce a deny with an error code.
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
- [Security model and threat model](docs/security-model.md)
- [Limitations](docs/limitations.md)
- [Related projects](docs/related-work.md)

## Roadmap

1. ~~Policy evaluation~~ (done)
2. Tool-call interception: a generic tool interface that blocks denied calls before execution
3. Audit logging with SQLite
4. Security scenario runner (unauthorized access, path traversal, prompt-injection-driven
   actions, approval bypass, and more)
5. CLI, JSON reports, GitHub Actions integration

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

Apache License 2.0. See [LICENSE](LICENSE).
