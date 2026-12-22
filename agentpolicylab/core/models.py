"""Authorization request and decision models.

These models are the trust boundary between an agent (untrusted) and the policy
engine. Everything an agent can influence is validated here before it reaches
policy evaluation:

* identifiers are restricted to a conservative character set and length,
* context values must be JSON scalars, so nested structures cannot be smuggled in,
* filesystem paths are lexically normalised so that ``/workspace/../etc/passwd``
  is evaluated as ``/etc/passwd``, not as something under ``/workspace``.

Lexical normalisation does not resolve symlinks and cannot prevent
time-of-check/time-of-use races. :class:`~agentpolicylab.tools.guard.ToolGuard`
re-checks the real path before a tool runs. See ``docs/limitations.md``.
"""

from __future__ import annotations

import posixpath
import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationInfo,
    field_validator,
    model_validator,
)

# Identifiers that end up in policy input, audit logs and reports. Kept strict on
# purpose: no whitespace, no control characters, no path separators.
_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
_ACTION_PATTERN = r"^[a-z][a-z0-9_.:-]{0,63}$"
_RESOURCE_TYPE_PATTERN = r"^[a-z][a-z0-9_-]{0,31}$"
_CONTEXT_KEY_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

MAX_RESOURCE_ID_LENGTH = 4096
MAX_CONTEXT_ENTRIES = 32
MAX_CONTEXT_STRING_LENGTH = 1024

Identifier = Annotated[str, StringConstraints(pattern=_ID_PATTERN)]
ActionName = Annotated[str, StringConstraints(pattern=_ACTION_PATTERN)]
ResourceType = Annotated[str, StringConstraints(pattern=_RESOURCE_TYPE_PATTERN)]
ContextValue = str | int | float | bool | None

FILE_RESOURCE_TYPE = "file"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class Agent(_Frozen):
    """The identity of the agent making the request.

    The ``id`` must come from the host application (how it launched or
    authenticated the agent), never from text the agent generated about itself.
    """

    id: Identifier


class Resource(_Frozen):
    """The thing an action targets, for example a file path or a command name."""

    type: ResourceType
    id: str = Field(min_length=1, max_length=MAX_RESOURCE_ID_LENGTH)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str, info: ValidationInfo) -> str:
        if _CONTROL_CHARS.search(value):
            raise ValueError("resource id must not contain control characters")
        # ``type`` is declared first, so it is already validated here. If it
        # failed validation it is absent and the request is rejected anyway.
        if info.data.get("type") == FILE_RESOURCE_TYPE:
            return normalize_file_path(value)
        return value


class AuthorizationRequest(_Frozen):
    """A single question: may ``agent`` perform ``action`` on ``resource``?"""

    agent: Agent
    action: ActionName
    resource: Resource
    context: dict[str, ContextValue] = Field(default_factory=dict)
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()), pattern=_ID_PATTERN)

    @field_validator("context")
    @classmethod
    def _validate_context(cls, value: dict[str, ContextValue]) -> dict[str, ContextValue]:
        if len(value) > MAX_CONTEXT_ENTRIES:
            raise ValueError(f"context may hold at most {MAX_CONTEXT_ENTRIES} entries")
        for key, item in value.items():
            if not re.match(_CONTEXT_KEY_PATTERN, key):
                raise ValueError("context keys must be lowercase snake_case identifiers")
            if isinstance(item, str) and len(item) > MAX_CONTEXT_STRING_LENGTH:
                raise ValueError(
                    f"context strings may be at most {MAX_CONTEXT_STRING_LENGTH} chars"
                )
            if isinstance(item, float) and item != item:  # NaN is not valid JSON
                raise ValueError("context values must not be NaN")
        return value

    def to_policy_input(self) -> dict[str, Any]:
        """The exact document sent to the policy engine as ``input``."""
        return {
            "agent": {"id": self.agent.id},
            "action": self.action,
            "resource": {"type": self.resource.type, "id": self.resource.id},
            "context": dict(self.context),
        }


class Decision(_Frozen):
    """The outcome of an authorization check.

    ``allow`` is only ever ``True`` when a policy engine returned a well-formed,
    explicit allow. Errors are recorded in ``error`` and always come with
    ``allow=False``.
    """

    allow: bool
    reasons: tuple[str, ...] = ()
    matched_grants: tuple[str, ...] = ()
    request_id: str | None = None
    decision_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    evaluator: str
    policy_version: str | None = None
    policy_digest: str | None = None
    error: str | None = None
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def _errors_never_allow(self) -> Decision:
        if self.error is not None and self.allow:
            raise ValueError("a decision that carries an error cannot allow")
        return self

    @property
    def denied(self) -> bool:
        return not self.allow


def normalize_file_path(raw: str) -> str:
    """Lexically normalise an absolute POSIX path.

    Rules:

    * must be absolute (relative paths depend on a working directory the policy
      cannot see, so they are ambiguous and rejected),
    * backslashes are rejected rather than guessed at,
    * ``.`` and ``..`` segments and repeated slashes are collapsed,
    * the result has no trailing slash (except the root ``/``).

    >>> normalize_file_path("/workspace/./notes/../secret.txt")
    '/workspace/secret.txt'
    >>> normalize_file_path("/workspace/../../etc/passwd")
    '/etc/passwd'
    """
    if "\\" in raw:
        raise ValueError("file paths must use '/' separators; backslashes are rejected")
    if not raw.startswith("/"):
        raise ValueError("file paths must be absolute")
    # posixpath.normpath keeps a leading '//' (POSIX allows it to be special);
    # we do not want two spellings of the same path, so collapse it first.
    normalised = posixpath.normpath("/" + raw.lstrip("/"))
    return normalised
