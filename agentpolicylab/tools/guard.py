"""Check every permission a tool call needs, then run the tool or refuse."""

from __future__ import annotations

import copy
import inspect
import logging
import os
import uuid
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from pydantic import ValidationError

from agentpolicylab.audit.base import AccessCheck, AuditLog
from agentpolicylab.core.models import (
    FILE_RESOURCE_TYPE,
    Agent,
    AuthorizationRequest,
    ContextValue,
)
from agentpolicylab.policy.authorizer import Authorizer
from agentpolicylab.tools.models import Access, CallStatus, Tool, ToolCallResult

logger = logging.getLogger(__name__)

ERROR_UNKNOWN_TOOL = "unknown_tool"
ERROR_INVALID_ARGUMENTS = "invalid_arguments"
ERROR_PATH_RESOLUTION = "path_resolution_failed"
ERROR_TOOL_FAILED = "tool_failed"
ERROR_AUDIT_FAILED = "audit_failed"


class ToolGuard:
    """Run tools for one agent, only when the policy allows it.

    ``agent_id`` and ``context`` come from the host application, never from the
    agent: an agent that could set them could choose its own permissions.

    File arguments are checked twice. The path is checked as written, then
    ``resolve_path`` follows symlinks, and if that leads somewhere else the real
    path must be allowed as well. The tool receives the final checked path, not
    the text the agent sent. Pass a different ``resolve_path`` for tools that
    work on a virtual filesystem.

    With an ``audit`` log, every call is recorded before the tool runs. If that
    fails, the tool does not run.
    """

    def __init__(
        self,
        authorizer: Authorizer,
        *,
        agent_id: str,
        tools: Iterable[Tool],
        context: Mapping[str, ContextValue] | None = None,
        resolve_path: Callable[[str], str] = os.path.realpath,
        audit: AuditLog | None = None,
    ) -> None:
        self._authorizer = authorizer
        self._agent = Agent(id=agent_id)
        self._context = dict(context or {})
        self._resolve_path = resolve_path
        self._audit = audit
        self._tools: dict[str, Tool] = {}
        for tool in tools:
            if tool.name in self._tools:
                raise ValueError(f"duplicate tool name: {tool.name!r}")
            self._tools[tool.name] = tool

    def call(self, tool_name: str, arguments: Mapping[str, Any]) -> ToolCallResult:
        """Check and run one call. Never raises for bad input or tool errors."""
        call_id = str(uuid.uuid4())
        tool = self._tools.get(tool_name) if isinstance(tool_name, str) else None
        # An unknown name is agent-controlled text, so it is not repeated back.
        name = tool.name if tool else "<unknown>"

        checks: list[AccessCheck] = []
        checked: dict[str, Any] | None = None
        error: str | None = ERROR_UNKNOWN_TOOL
        if tool is not None:
            checked, error = self._check_call(tool, arguments, checks)
        decisions = tuple(check.decision for check in checks)

        # Record the decision first: a call that cannot be recorded does not run.
        if self._audit is not None:
            try:
                self._audit.call_decided(
                    call_id=call_id,
                    agent_id=self._agent.id,
                    tool=name,
                    allowed=checked is not None,
                    error=error,
                    checks=checks,
                )
            except Exception:
                logger.exception("could not record the decision for call %s", call_id)
                checked, error = None, ERROR_AUDIT_FAILED

        if tool is None or checked is None:
            return ToolCallResult(
                name, CallStatus.DENIED, decisions=decisions, error=error, call_id=call_id
            )

        value: Any = None
        exception: Exception | None = None
        status = CallStatus.SUCCEEDED
        try:
            value = tool.func(**checked)
        except Exception as exc:
            status, error, exception = CallStatus.FAILED, ERROR_TOOL_FAILED, exc

        if self._audit is not None:
            try:
                self._audit.call_finished(call_id=call_id, status=status.value, error=error)
            except Exception:
                logger.exception("could not record the result of call %s", call_id)
                error = ERROR_AUDIT_FAILED

        return ToolCallResult(
            name,
            status,
            decisions=decisions,
            error=error,
            value=value,
            exception=exception,
            call_id=call_id,
        )

    def _check_call(
        self, tool: Tool, arguments: Mapping[str, Any], checks: list[AccessCheck]
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Return the arguments to run with, or ``None`` and an error code."""
        try:
            # Copy first, so nothing can change a value after it was checked.
            bound = inspect.signature(tool.func).bind(**copy.deepcopy(dict(arguments)))
        except Exception:
            return None, ERROR_INVALID_ARGUMENTS
        bound.apply_defaults()
        checked = dict(bound.arguments)

        for access in tool.accesses:
            resource_id, error = self._check(access, checked[access.param], checks)
            if resource_id is None:
                return None, error
            checked[access.param] = resource_id
        return checked, None

    def _check(
        self, access: Access, value: object, checks: list[AccessCheck]
    ) -> tuple[str | None, str | None]:
        """Return the resource id the tool may use, or ``None`` and an error code."""
        # An exact type check: a str subclass could show the policy one value
        # and the tool another.
        if type(value) is not str:
            return None, ERROR_INVALID_ARGUMENTS

        resource_id, error = self._authorize(access, value, checks)
        if resource_id is None or access.resource_type != FILE_RESOURCE_TYPE:
            return resource_id, error

        try:
            real_path = self._resolve_path(resource_id)
        except Exception:
            logger.warning("could not resolve a file path for action %s", access.action)
            return None, ERROR_PATH_RESOLUTION
        if real_path == resource_id:
            return resource_id, None
        return self._authorize(access, real_path, checks)

    def _authorize(
        self, access: Access, resource_id: str, checks: list[AccessCheck]
    ) -> tuple[str | None, str | None]:
        request = {
            "agent": self._agent,
            "action": access.action,
            "resource": {"type": access.resource_type, "id": resource_id},
            "context": self._context,
        }
        decision = self._authorizer.authorize(request)
        try:
            # Validation normalises the id, so read it back instead of using the raw one.
            valid_id = AuthorizationRequest.model_validate(request).resource.id
        except ValidationError:
            valid_id = None
        checks.append(AccessCheck(access.action, access.resource_type, valid_id, decision))
        if not decision.allow or valid_id is None:
            return None, decision.error
        return valid_id, None
