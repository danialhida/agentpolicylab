# Policy configuration

The reference policy is in `policies/authz`. The rules are in `authz.rego` and the configuration is
in `data.json`.

## Model

- An **agent** has roles. It can be switched off with `"disabled": true`.
- A **role** has grants.
- A **grant** allows one action on one resource type, within a scope.

Everything else is denied.

## Grant fields

| Field | Used for | Meaning |
| --- | --- | --- |
| `id` | all | Name reported in the decision |
| `action` | all | For example `file.read` |
| `resource_type` | all | For example `file` or `command` |
| `paths` | files | Directories or files the grant covers, including everything below them |
| `ids` | other types | Exact resource ids |
| `environments` | optional | The grant only applies when `context.environment` is in this list |

`/workspace/docs` covers `/workspace/docs/a.md`, but not `/workspace/docs-private/a.md`.

## Example

```json
{
  "id": "run-tests",
  "action": "command.execute",
  "resource_type": "command",
  "ids": ["pytest", "ruff"],
  "environments": ["dev", "ci"]
}
```

## Changing the policy

Update `policy_version` in `data.json` whenever you change the policy, then run the Rego tests:

```bash
opa test policies/authz -v
```

## Writing your own policy

A policy package must define a `decision` rule with this shape:

```json
{"allow": false, "reasons": ["..."], "matched_grants": [], "policy_version": "..."}
```

`allow` must be a real boolean. Any other value is treated as an error and denied.
