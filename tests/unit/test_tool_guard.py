from __future__ import annotations

from typing import Any

import pytest

from agentpolicylab import Access, Authorizer, CallStatus, Tool, ToolGuard
from agentpolicylab.core.errors import PolicyEvaluatorUnavailableError
from agentpolicylab.policy.base import EvaluationResult
from tests.conftest import ALLOW, DENY, FakeEvaluator

READ = Access("file.read", "file", "path")


def unchanged(path: str) -> str:
    return path


class Recorder:
    """A tool body that records each time it really runs."""

    def __init__(self) -> None:
        self.paths: list[str] = []

    def read(self, path: str) -> str:
        self.paths.append(path)
        return "contents"


def make_guard(
    outcome: EvaluationResult | Exception, *tools: Tool, **kwargs: Any
) -> tuple[ToolGuard, FakeEvaluator]:
    evaluator = FakeEvaluator(outcome)
    kwargs.setdefault("resolve_path", unchanged)
    guard = ToolGuard(Authorizer(evaluator), agent_id="research-agent", tools=tools, **kwargs)
    return guard, evaluator


def test_allowed_call_runs_and_returns_the_value() -> None:
    recorder = Recorder()
    guard, evaluator = make_guard(
        ALLOW, Tool("read", recorder.read, (READ,)), context={"environment": "ci"}
    )
    result = guard.call("read", {"path": "/workspace/docs/a.md"})

    assert result.status is CallStatus.SUCCEEDED
    assert result.executed is True
    assert result.value == "contents"
    assert result.error is None
    assert evaluator.calls[0].agent.id == "research-agent"
    assert evaluator.calls[0].context == {"environment": "ci"}


@pytest.mark.parametrize(
    ("outcome", "error"),
    [
        (DENY, None),
        (PolicyEvaluatorUnavailableError("down"), "evaluator_unavailable"),
        (RuntimeError("bug"), "internal_error"),
    ],
)
def test_denied_call_never_runs(outcome: EvaluationResult | Exception, error: str | None) -> None:
    recorder = Recorder()
    guard, _ = make_guard(outcome, Tool("read", recorder.read, (READ,)))
    result = guard.call("read", {"path": "/workspace/docs/a.md"})

    assert result.status is CallStatus.DENIED
    assert result.executed is False
    assert result.error == error
    assert len(result.decisions) == 1
    assert recorder.paths == []


@pytest.mark.parametrize("name", ["missing", "", None, ["read"]])
def test_unknown_tool_is_denied(name: Any) -> None:
    guard, evaluator = make_guard(ALLOW)
    result = guard.call(name, {})
    assert result.status is CallStatus.DENIED
    assert result.error == "unknown_tool"
    assert evaluator.calls == []


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"path": "/a", "extra": 1},
        {"path": None},
        {"path": 7},
        {"path": ["/a"]},
        {1: "/a"},
        None,
        "path",
    ],
)
def test_bad_arguments_are_denied(arguments: Any) -> None:
    recorder = Recorder()
    guard, evaluator = make_guard(ALLOW, Tool("read", recorder.read, (READ,)))
    result = guard.call("read", arguments)
    assert result.status is CallStatus.DENIED
    assert result.error == "invalid_arguments"
    assert evaluator.calls == []
    assert recorder.paths == []


def test_default_values_are_checked_too() -> None:
    def read(path: str = "/etc/passwd") -> str:
        return path

    guard, evaluator = make_guard(DENY, Tool("read", read, (READ,)))
    assert guard.call("read", {}).status is CallStatus.DENIED
    assert evaluator.calls[0].resource.id == "/etc/passwd"


def test_every_access_must_be_allowed() -> None:
    copied: list[tuple[str, str]] = []

    def copy_file(src: str, dst: str) -> None:
        copied.append((src, dst))

    class ReadOnly(FakeEvaluator):
        def evaluate(self, request: Any) -> EvaluationResult:
            self.calls.append(request)
            return ALLOW if request.action == "file.read" else DENY

    evaluator = ReadOnly(DENY)
    tool = Tool(
        "copy",
        copy_file,
        (Access("file.read", "file", "src"), Access("file.write", "file", "dst")),
    )
    guard = ToolGuard(
        Authorizer(evaluator), agent_id="research-agent", tools=[tool], resolve_path=unchanged
    )
    result = guard.call("copy", {"src": "/a", "dst": "/b"})

    assert result.status is CallStatus.DENIED
    assert [decision.allow for decision in result.decisions] == [True, False]
    assert copied == []


def test_tool_error_is_reported_without_leaking_into_repr() -> None:
    def read(path: str) -> str:
        raise OSError("token=hunter2")

    guard, _ = make_guard(ALLOW, Tool("read", read, (READ,)))
    result = guard.call("read", {"path": "/a"})
    assert result.status is CallStatus.FAILED
    assert result.executed is True
    assert result.error == "tool_failed"
    assert isinstance(result.exception, OSError)
    assert "hunter2" not in repr(result)


def test_result_value_is_not_in_repr() -> None:
    guard, _ = make_guard(ALLOW, Tool("read", Recorder().read, (READ,)))
    assert "contents" not in repr(guard.call("read", {"path": "/a"}))


def test_duplicate_tool_names_are_rejected() -> None:
    tool = Tool("read", Recorder().read, (READ,))
    with pytest.raises(ValueError, match="duplicate"):
        make_guard(ALLOW, tool, tool)


class TestToolDefinition:
    def test_needs_an_access(self) -> None:
        with pytest.raises(ValueError, match="at least one access"):
            Tool("read", Recorder().read, ())

    def test_access_must_name_a_real_parameter(self) -> None:
        with pytest.raises(ValueError, match="no parameter named"):
            Tool("read", Recorder().read, (Access("file.read", "file", "file"),))

    def test_unseen_parameters_must_be_declared(self) -> None:
        def write(path: str, text: str) -> None: ...

        access = Access("file.write", "file", "path")
        with pytest.raises(ValueError, match="never sees"):
            Tool("write", write, (access,))
        Tool("write", write, (access,), unchecked_params=frozenset({"text"}))

    def test_parameter_cannot_be_checked_and_unchecked(self) -> None:
        with pytest.raises(ValueError, match="checked and unchecked"):
            Tool("read", Recorder().read, (READ,), unchecked_params=frozenset({"path"}))

    def test_open_ended_signatures_are_rejected(self) -> None:
        def read(path: str, **kwargs: Any) -> None: ...

        with pytest.raises(ValueError, match="named parameters"):
            Tool("read", read, (READ,))

    def test_async_tools_are_rejected(self) -> None:
        async def read(path: str) -> None: ...

        with pytest.raises(ValueError, match="async"):
            Tool("read", read, (READ,))
