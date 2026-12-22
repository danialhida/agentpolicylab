# Architecture

| Package | Job |
| --- | --- |
| `agentpolicylab.core` | Validated request and decision models, and the error types |
| `agentpolicylab.policy` | Loads policy, asks Open Policy Agent, turns every failure into a deny |
| `agentpolicylab.tools` | Checks a tool call before the tool runs |
| `agentpolicylab.audit` | Records tool calls in an append-only SQLite log |
| `agentpolicylab.scenarios` | Runs attack scenarios through the guard on a pretend filesystem |

## How a tool call is checked

1. The host application creates a `ToolGuard` with an agent id, a context and a list of tools.
2. The agent asks for a tool by name, with arguments. `ToolGuard.call` copies the arguments and
   matches them to the tool's parameters. An unknown tool or a wrong argument is denied here.
3. For each `Access` the tool declares, the guard builds an authorization request and passes it to
   the `Authorizer`.
4. The `Authorizer` validates the request and asks an evaluator (`OpaCliEvaluator` or
   `OpaHttpEvaluator`) for a decision.
5. For files, the guard follows symlinks. If the real path is different, it is checked as well.
6. If there is an audit log, the decision is saved. If that fails, the call is denied.
7. The tool runs only if every decision was an allow. It receives the checked values.
8. If there is an audit log, the result (succeeded or failed) is saved.

## Decisions

A `Decision` records the reasons, the matching grants and the policy version. `OpaCliEvaluator`
also records a SHA-256 digest of the policy files it evaluated. A decision with an `error` can
never allow: the model rejects it.

## Adding an evaluator

Implement the `PolicyEvaluator` protocol: a `name` and an `evaluate` method that returns an
`EvaluationResult`. Raise a `PolicyError` subclass on failure. The `Authorizer` turns any
exception into a deny.
