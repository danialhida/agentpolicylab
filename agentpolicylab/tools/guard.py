"""Check every permission a tool call needs, then run the tool or refuse."""

from __future__ import annotations

import copy
import inspect
import logging
import os
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from agentpolicylab.core.models import (
    FILE_RESOURCE_TYPE,
    Agent,
    AuthorizationRequest,
    ContextValue,
    Decision,
)
from agentpolicylab.policy.authorizer import Authorizer
from agentpolicylab.tools.models import Access, CallStatus, Tool, ToolCallResult

logger = logging.getLogger(__name__)

ERROR_UNKNOWN_TOOL = "unknown_tool"
ERROR_INVALID_ARGUMENTS = "invalid_arguments"
ERROR_PATH_RESOLUTION = "path_resolution_failed"
ERROR_TOOL_FAILED = "tool_failed"


class ToolGuard:
    """Run tools for one agent, only when the policy allows it.

    ``agent_id`` and ``context`` come from the host application, never from the
    agent: an agent that could set them could choose its own permissions.

    File arguments are checked twice. The path is checked as written, then
    ``resolve_path`` follows symlinks, and if that leads somewhere else the real
    path must be allowed as well. The tool receives the final checked path, not
    the text the agent sent. Pass a different ``resolve_path`` for tools that
    work on a virtual filesystem.
    """

    def __init__(
        self,
        authorizer: Authorizer,
        *,
        agent_id: str,
        tools: Iterable[Tool],
        context: Mapping[str, ContextValue] | None = None,
        resolve_path: Callable[[str], str] = os.path.realpath,
    ) -> None:
        self._authorizer = authorizer
        self._agent = Agent(id=agent_id)
        self._context = dict(context or {})
        self._resolve_path = resolve_path
        self._tools: dict[str, Tool] = {}
        for tool in tools:
            if tool.name in self._tools:
                raise ValueError(f"duplicate tool name: {tool.name!r}")
            self._tools[tool.name] = tool

    def call(self, tool_name: str, arguments: Mapping[str, Any]) -> ToolCallResult:
        """Check and run one call. Never raises for bad input or tool errors."""
        tool = self._tools.get(tool_name) if isinstance(tool_name, str) else None
        if tool is None:
            # The name is agent-controlled text, so it is not repeated back.
            return ToolCallResult("<unknown>", CallStatus.DENIED, error=ERROR_UNKNOWN_TOOL)

        try:
            # Copy first, so nothing can change a value after it was checked.
            bound = inspect.signature(tool.func).bind(**copy.deepcopy(dict(arguments)))
        except Exception:
            return ToolCallResult(tool.name, CallStatus.DENIED, error=ERROR_INVALID_ARGUMENTS)
        bound.apply_defaults()
        checked = bound.arguments

        decisions: list[Decision] = []
        for access in tool.accesses:
            resource_id, error = self._check(access, checked[access.param], decisions)
            if resource_id is None:
                return ToolCallResult(
                    tool.name, CallStatus.DENIED, decisions=tuple(decisions), error=error
                )
            checked[access.param] = resource_id

        try:
            value = tool.func(**checked)
        except Exception as exc:
            return ToolCallResult(
                tool.name,
                CallStatus.FAILED,
                decisions=tuple(decisions),
                error=ERROR_TOOL_FAILED,
                exception=exc,
            )
        return ToolCallResult(
            tool.name, CallStatus.SUCCEEDED, decisions=tuple(decisions), value=value
        )

    def _check(
        self, access: Access, value: object, decisions: list[Decision]
    ) -> tuple[str | None, str | None]:
        """Return the resource id the tool may use, or ``None`` and an error code."""
        # An exact type check: a str subclass could show the policy one value
        # and the tool another.
        if type(value) is not str:
            return None, ERROR_INVALID_ARGUMENTS

        resource_id, error = self._authorize(access, value, decisions)
        if resource_id is None or access.resource_type != FILE_RESOURCE_TYPE:
            return resource_id, error

        try:
            real_path = self._resolve_path(resource_id)
        except Exception:
            logger.warning("could not resolve a file path for action %s", access.action)
            return None, ERROR_PATH_RESOLUTION
        if real_path == resource_id:
            return resource_id, None
        return self._authorize(access, real_path, decisions)

    def _authorize(
        self, access: Access, resource_id: str, decisions: list[Decision]
    ) -> tuple[str | None, str | None]:
        request = {
            "agent": self._agent,
            "action": access.action,
            "resource": {"type": access.resource_type, "id": resource_id},
            "context": self._context,
        }
        decision = self._authorizer.authorize(request)
        decisions.append(decision)
        if not decision.allow:
            return None, decision.error
        # Validation normalises the id, so read it back instead of using the raw one.
        return AuthorizationRequest.model_validate(request).resource.id, None
