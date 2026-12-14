# Security policy

## Status

AgentPolicyLab is pre-release software (0.x). It has not had an independent security review and
should not be used as a production security control. See [docs/limitations.md](docs/limitations.md).

## Supported versions

Only the latest commit on `main` receives fixes.

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub's private vulnerability reporting on this repository
(**Security** tab, then **Report a vulnerability**). Include:

- what you found and its impact,
- steps or a test case to reproduce it,
- the commit you tested.

You should get a first reply within 7 days. Fixes will come with a regression test.

## In scope

- An authorization request that is allowed when the policy should deny it
- Any failure path that does not fail closed
- Path normalisation bypasses
- Secrets or sensitive input leaking into errors, decisions or policy evaluation

Bugs in OPA itself should be reported to the
[OPA project](https://github.com/open-policy-agent/opa/security).
