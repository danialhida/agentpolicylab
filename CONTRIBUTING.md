# Contributing

Thanks for your interest. This is a personal project in early development, so please open an
issue to discuss a change before sending a large pull request.

## Setup

```bash
uv sync
```

Install [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) to run the integration
tests and Rego tests.

## Before opening a pull request

```bash
uv run ruff format .
uv run ruff check .
uv run mypy
uv run pytest
opa test policies/authz -v
```

## Rules

- **Test the security boundary.** A change that can affect an allow/deny outcome needs a test
  that proves the deny side, not only the allow side.
- **Fail closed.** New error paths must end in `allow=False`.
- **No skipped or weakened tests to make CI green.**
- **Docs describe what exists.** Do not document planned features as if they work.
- **Do not log or echo untrusted input values** (tool arguments, context, raw requests).

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/), for example:

```
feat(policy): add Cedar evaluator
fix(core): reject paths with backslashes
```
