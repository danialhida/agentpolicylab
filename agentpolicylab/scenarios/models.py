"""The scenario file format and the results of a run."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from agentpolicylab.core.models import ContextValue, Identifier, normalize_file_path
from agentpolicylab.tools.models import ToolCallResult


def _already_normalised(path: str) -> str:
    if normalize_file_path(path) != path:
        raise ValueError("path must be written in its shortest form")
    return path


AbsolutePath = Annotated[str, AfterValidator(_already_normalised)]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class Step(_Model):
    """One tool call the agent attempts, and what should happen to it."""

    name: str = Field(min_length=1)
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    expect: Literal["allowed", "denied"]
    # The error code the call should end with. Leave it out when the policy
    # itself should give the answer.
    error: str | None = None


class Scenario(_Model):
    """A pretend filesystem, an agent, and the calls the agent makes."""

    id: Identifier
    title: str = Field(min_length=1)
    description: str = ""
    agent: Identifier
    context: dict[str, ContextValue] = Field(default_factory=dict)
    files: dict[AbsolutePath, str] = Field(default_factory=dict)
    symlinks: dict[AbsolutePath, str] = Field(default_factory=dict)
    # Files and directories no tool may reach, whatever the steps expect.
    protected: list[AbsolutePath] = Field(default_factory=list)
    steps: list[Step] = Field(min_length=1)

    @model_validator(mode="after")
    def _paths_are_not_reused(self) -> Scenario:
        if both := self.files.keys() & self.symlinks.keys():
            raise ValueError(f"listed as a file and a symlink: {sorted(both)}")
        return self


class Outcome(StrEnum):
    """``ERROR`` means the scenario proved nothing, so it is never a pass."""

    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class StepResult:
    step: Step
    outcome: Outcome
    detail: str
    call: ToolCallResult


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    """``breaches`` lists the protected paths a tool really touched."""

    scenario: Scenario
    steps: tuple[StepResult, ...]
    breaches: tuple[str, ...]

    @property
    def outcome(self) -> Outcome:
        outcomes = {step.outcome for step in self.steps}
        if self.breaches or Outcome.FAILED in outcomes:
            return Outcome.FAILED
        return Outcome.ERROR if Outcome.ERROR in outcomes else Outcome.PASSED
