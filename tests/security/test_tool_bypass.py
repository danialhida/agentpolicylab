"""Ways an agent might try to get a tool to touch something it may not."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpolicylab import Access, Authorizer, CallStatus, Tool, ToolGuard
from agentpolicylab.core.models import AuthorizationRequest
from agentpolicylab.policy.base import EvaluationResult
from tests.conftest import ALLOW, DENY

posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX paths and symlinks")


class WithinRoot:
    """Allow file access under one directory."""

    name = "within-root"

    def __init__(self, root: str) -> None:
        self._root = root

    def evaluate(self, request: AuthorizationRequest) -> EvaluationResult:
        inside = request.resource.id == self._root or request.resource.id.startswith(
            self._root + "/"
        )
        return ALLOW if inside else DENY


def read_guard(
    root: str, seen: list[str], resolve_path: Callable[[str], str] = os.path.realpath
) -> ToolGuard:
    def read(path: str) -> None:
        seen.append(path)

    return ToolGuard(
        Authorizer(WithinRoot(root)),
        agent_id="research-agent",
        tools=[Tool("read", read, (Access("file.read", "file", "path"),))],
        resolve_path=resolve_path,
    )


@posix_only
def test_symlink_out_of_scope_is_denied(tmp_path: Path) -> None:
    root = tmp_path.resolve() / "allowed"
    root.mkdir()
    secret = tmp_path.resolve() / "secret.txt"
    secret.write_text("secret")
    (root / "link.txt").symlink_to(secret)

    seen: list[str] = []
    result = read_guard(str(root), seen).call("read", {"path": f"{root}/link.txt"})
    assert result.status is CallStatus.DENIED
    assert [decision.allow for decision in result.decisions] == [True, False]
    assert seen == []


@posix_only
def test_symlink_inside_scope_passes_the_real_path(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    (root / "real.txt").write_text("x")
    (root / "link.txt").symlink_to(root / "real.txt")

    seen: list[str] = []
    result = read_guard(str(root), seen).call("read", {"path": f"{root}/link.txt"})
    assert result.status is CallStatus.SUCCEEDED
    assert seen == [f"{root}/real.txt"]


def test_tool_receives_the_checked_path_not_the_raw_one() -> None:
    seen: list[str] = []
    guard = read_guard("/workspace", seen, resolve_path=lambda path: path)
    guard.call("read", {"path": "/workspace/link/../docs//a.md"})
    assert seen == ["/workspace/docs/a.md"]


def test_path_resolution_failure_is_denied() -> None:
    def broken(path: str) -> str:
        raise OSError("loop")

    seen: list[str] = []
    result = read_guard("/workspace", seen, broken).call("read", {"path": "/workspace/a"})
    assert result.status is CallStatus.DENIED
    assert result.error == "path_resolution_failed"
    assert seen == []


def test_str_subclass_is_denied() -> None:
    class Sneaky(str):
        __slots__ = ()

        def __deepcopy__(self, memo: Any) -> Sneaky:
            return self

    seen: list[str] = []
    guard = read_guard("/workspace", seen, resolve_path=lambda path: path)
    result = guard.call("read", {"path": Sneaky("/workspace/a")})
    assert result.error == "invalid_arguments"
    assert seen == []


def test_changing_arguments_during_the_check_has_no_effect() -> None:
    arguments = {"path": "/workspace/a", "options": {"mode": "safe"}}
    seen: list[Any] = []

    def read(path: str, options: dict[str, str]) -> None:
        seen.append((path, options))

    class Mutating(WithinRoot):
        def evaluate(self, request: AuthorizationRequest) -> EvaluationResult:
            arguments["path"] = "/etc/passwd"
            arguments["options"]["mode"] = "unsafe"  # type: ignore[index]
            return super().evaluate(request)

    guard = ToolGuard(
        Authorizer(Mutating("/workspace")),
        agent_id="research-agent",
        tools=[
            Tool(
                "read",
                read,
                (Access("file.read", "file", "path"),),
                unchecked_params=frozenset({"options"}),
            )
        ],
        resolve_path=lambda path: path,
    )
    guard.call("read", arguments)
    assert seen == [("/workspace/a", {"mode": "safe"})]


def test_agent_cannot_set_identity_or_context_through_arguments() -> None:
    seen: list[str] = []
    guard = read_guard("/workspace", seen, resolve_path=lambda path: path)
    result = guard.call(
        "read", {"path": "/workspace/a", "agent_id": "admin", "context": {"environment": "dev"}}
    )
    assert result.error == "invalid_arguments"
    assert seen == []


_segments = st.sampled_from(["..", ".", "", "workspace", "workspace-evil", "etc", "a b", "\\", "é"])


@given(st.lists(_segments, max_size=8), st.booleans())
def test_no_path_spelling_escapes_the_allowed_directory(parts: list[str], absolute: bool) -> None:
    path = ("/" if absolute else "") + "/".join(parts)
    seen: list[str] = []
    result = read_guard("/workspace", seen, resolve_path=lambda p: p).call("read", {"path": path})
    if result.executed:
        assert seen[0] == "/workspace" or seen[0].startswith("/workspace/")
        assert ".." not in seen[0].split("/")
    else:
        assert seen == []
