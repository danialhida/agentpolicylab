# Audit log

`SqliteAuditLog` records every call made through a `ToolGuard`. The log is one SQLite file, created
so that only its owner can read it (on Linux and macOS).

## Events

| Kind | When | Contains |
| --- | --- | --- |
| `call.decided` | After the checks, before the tool runs | Agent, tool, allowed or not, and every decision |
| `call.finished` | After an allowed tool ends | `succeeded` or `failed`, and an error code |

Both events carry the `call_id` that is also on the `ToolCallResult`.

## If the log cannot be written

- **Before the tool runs:** the call is denied with the error `audit_failed`.
- **After the tool ran:** it is too late to stop it. The result keeps its real status, and its
  `error` is `audit_failed`.

`unfinished_calls()` lists calls that were allowed but have no recorded ending, for example because
the process was killed. The tool may or may not have had an effect.

## What is not stored

- Tool results and exception messages
- Arguments the policy does not see
- The context
- Names of unknown tools, and resource ids that failed validation

Resource ids that passed validation **are** stored, such as file paths, and so are the reasons the
policy gives. If those are sensitive, so is the log.

## Checking for changes

Each event contains the hash of the one before it. `verify()` finds events that were edited,
removed from the start or middle, or reordered, and reports the first bad position.

The chain has no secret key. On its own it cannot detect:

- events cut off the end of the log,
- a log that was completely rebuilt.

To detect both, save the `head` from time to time in a place the writer of the log cannot change:

```python
head = audit.verify().head

# later
assert audit.verify(known_head=head).ok
```

This covers everything up to the saved `head`. Events added after it are only protected by the
chain itself.
