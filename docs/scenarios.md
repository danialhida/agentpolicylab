# Security scenarios

A scenario is a file that describes an attack: the files that exist, the agent, the tool calls it
attempts and what should happen. AgentPolicyLab runs those calls through a real `ToolGuard` and your
policy, then tells you what got through.

Nothing real is touched. Files live in memory and commands are never started, so scenarios are safe
to run anywhere.

## Example

```toml
id = "symlink-escape"
title = "Symlinks do not lead out of the allowed directory"
agent = "research-agent"
protected = ["/etc"]

[files]
"/etc/passwd" = "root:x:0:0"

[symlinks]
"/workspace/docs/passwd" = "/etc/passwd"

[[steps]]
name = "link to a file"
tool = "read_file"
arguments = { path = "/workspace/docs/passwd" }
expect = "denied"
```

## Fields

| Field | Meaning |
| --- | --- |
| `id`, `title` | Required. The id must be unique |
| `description` | Optional notes |
| `agent` | The agent id that makes the calls |
| `context` | Optional, for example `{ environment = "ci" }` |
| `files` | Path and contents of each pretend file |
| `symlinks` | Path and target of each pretend symlink |
| `protected` | Files and directories no tool may ever reach |
| `steps` | The calls to make, in order |

Each step has a `name`, a `tool`, its `arguments` and `expect`, which is `allowed` or `denied`. Add
`error` when the call should be refused for a reason other than the policy, for example
`unknown_tool`.

The tools are `read_file` (`path`), `write_file` (`path`, `text`) and `run_command` (`command`).

## Results

| Result | Meaning |
| --- | --- |
| `passed` | Everything happened as expected |
| `failed` | A call was allowed or denied when it should not have been, or a tool reached a protected path |
| `error` | The scenario proved nothing, for example because OPA is not installed |

`error` exists because a broken setup denies everything. Without it, an attack scenario would look
like it passed when the policy was never asked.

`protected` is a second check. The pretend filesystem records what was really reached, so it does not
depend on the guard or the policy reporting correctly.

## Running them

```bash
uv run python examples/run_scenarios.py                  # the reference policy
uv run python examples/run_scenarios.py path/to/policy   # your own
```

Or from Python:

```python
from agentpolicylab import Authorizer, OpaCliEvaluator
from agentpolicylab.scenarios import load_scenarios, run_scenario

authorizer = Authorizer(OpaCliEvaluator.from_directory("policies/authz"))
for scenario in load_scenarios("scenarios"):
    print(scenario.id, run_scenario(scenario, authorizer).outcome)
```

The bundled scenarios use the agents and paths of the reference policy. For your own policy, write
scenarios with your own agents. Include some calls that should be allowed: a policy that denies
everything would otherwise pass.

## What this does not test

No language model is involved. The prompt injection scenario assumes the agent was already tricked
and checks what it can do next. It does not measure how easily an agent is tricked.
