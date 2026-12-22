# Limitations

- **Not reviewed.** There has been no independent security review. Do not use this as a production
  security control.
- **The guard is not a sandbox.** It only controls calls that go through `ToolGuard.call`. If an
  agent can run code or reach a tool another way, the guard does not see it.
- **Tools are trusted.** Once allowed, a tool can do anything its code does.
- **Unchecked parameters.** The policy does not see parameters listed in `unchecked_params`. For
  example, allowing the command `pytest` says nothing about the arguments given to it.
- **File races.** A path is resolved before the tool runs. Someone who can change the filesystem
  between the check and the use could still swap in a symlink.
- **Hard links** cannot be told apart from ordinary files, so they are not detected.
- **Windows file paths** are not supported. Paths must be absolute and use `/`, so with the default
  `resolve_path`, file calls on Windows are denied.
- **Scenarios only test what they describe.** Passing all of them does not prove a policy is safe.
- **No human approval.** There is no way yet to hold an action until a person approves it.
- **No async tools.** They are rejected when the `Tool` is created.
- **HTTP decisions have no digest.** An OPA server does not say which files it loaded, so only the
  policy version is recorded.
- **The audit log is not tamper-proof.** Someone who can write to the file can rebuild the whole
  chain. See [Audit log](audit-log.md).
- **The audit log grows forever.** There is no rotation, and reading or verifying it loads every
  event into memory.
