"""What the tool guard needs from an audit log."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from agentpolicylab.core.models import Decision


@dataclass(frozen=True, slots=True)
class AccessCheck:
    """One question the guard asked, and the answer.

    ``resource_id`` is the validated, normalised id. It is ``None`` when the
    request was invalid, because the raw value is untrusted text.
    """

    action: str
    resource_type: str
    resource_id: str | None
    decision: Decision


class AuditLog(Protocol):
    """Somewhere to record tool calls.

    Both methods must raise if the event was not stored. The guard refuses to
    run a tool when ``call_decided`` raises.
    """

    def call_decided(
        self,
        *,
        call_id: str,
        agent_id: str,
        tool: str,
        allowed: bool,
        error: str | None,
        checks: Sequence[AccessCheck],
    ) -> None:
        """Record the outcome of the checks, before the tool runs."""

    def call_finished(self, *, call_id: str, status: str, error: str | None) -> None:
        """Record how an allowed call ended."""
