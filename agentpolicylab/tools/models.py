"""Tool definitions and the result of a guarded call."""

from __future__ import annotations

import inspect
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from agentpolicylab.core.models import Decision


@dataclass(frozen=True, slots=True)
class Access:
    """One permission a tool needs.

    ``param`` names the tool argument that holds the resource id, so the value
    that is checked is the value the tool receives.
    """

    action: str
    resource_type: str
    param: str


@dataclass(frozen=True, slots=True)
class Tool:
    """A callable an agent may ask for, and the permissions each call needs.

    The policy only sees the parameters named in ``accesses``. Every other
    parameter must be listed in ``unchecked_params``. That makes the gap visible
    in code review instead of leaving it to be discovered later.
    """

    name: str
    func: Callable[..., Any]
    accesses: tuple[Access, ...]
    unchecked_params: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not self.accesses:
            raise ValueError(f"tool {self.name!r} must declare at least one access")
        if inspect.iscoroutinefunction(self.func) or inspect.isasyncgenfunction(self.func):
            raise ValueError(f"tool {self.name!r} is async, which is not supported yet")

        parameters = inspect.signature(self.func).parameters.values()
        for parameter in parameters:
            if parameter.kind not in (parameter.POSITIONAL_OR_KEYWORD, parameter.KEYWORD_ONLY):
                raise ValueError(
                    f"tool {self.name!r} must take only named parameters, "
                    f"not *args, **kwargs or positional-only ones"
                )

        names = {parameter.name for parameter in parameters}
        checked = {access.param for access in self.accesses}
        if unknown := (checked | self.unchecked_params) - names:
            raise ValueError(f"tool {self.name!r} has no parameter named {sorted(unknown)}")
        if both := checked & self.unchecked_params:
            raise ValueError(f"tool {self.name!r} lists {sorted(both)} as checked and unchecked")
        if missing := names - checked - self.unchecked_params:
            raise ValueError(
                f"tool {self.name!r} has parameters the policy never sees: {sorted(missing)}. "
                f"Add an access for them or list them in unchecked_params"
            )


class CallStatus(StrEnum):
    SUCCEEDED = "succeeded"
    DENIED = "denied"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class ToolCallResult:
    """What happened to one tool call.

    * ``SUCCEEDED``: every access was allowed and the tool returned ``value``.
    * ``DENIED``: the tool did not run. ``error`` is set when the call was
      refused for a reason other than the policy saying no.
    * ``FAILED``: the tool was allowed, ran, and raised ``exception``. It may
      have had side effects before that.

    ``error`` is ``audit_failed`` when the audit log could not be written. With
    ``DENIED`` the tool did not run. With another status it did run, and only
    the record of how it ended is missing.

    ``value`` and ``exception`` are left out of ``repr`` because they can hold
    file contents or secrets that should not end up in logs.
    """

    tool: str
    status: CallStatus
    decisions: tuple[Decision, ...] = ()
    error: str | None = None
    value: Any = field(default=None, repr=False)
    exception: Exception | None = field(default=None, repr=False)
    call_id: str = ""

    @property
    def executed(self) -> bool:
        return self.status is not CallStatus.DENIED
