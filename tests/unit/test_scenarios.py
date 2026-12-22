from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from agentpolicylab import Authorizer
from agentpolicylab.core.errors import PolicyEvaluatorUnavailableError, ScenarioError
from agentpolicylab.scenarios import (
    Outcome,
    Scenario,
    ScenarioResult,
    load_scenario,
    load_scenarios,
    run_scenario,
)
from agentpolicylab.scenarios.sandbox import Sandbox
from tests.conftest import ALLOW, DENY, FakeEvaluator

VALID = """
id = "{id}"
title = "Example"
agent = "research-agent"

[[steps]]
name = "read"
tool = "read_file"
arguments = {{ path = "/a" }}
expect = "denied"
"""


def run(outcome: Any, *steps: dict[str, Any], **fields: Any) -> ScenarioResult:
    scenario = Scenario.model_validate(
        {
            "id": "example",
            "title": "Example",
            "agent": "research-agent",
            "files": {"/a": "text", "/etc/passwd": "secret"},
            "steps": [
                {"name": "step", "tool": "read_file", "arguments": {"path": "/a"}, **step}
                for step in steps
            ],
            **fields,
        }
    )
    return run_scenario(scenario, Authorizer(FakeEvaluator(outcome)))


class TestJudging:
    def test_expected_results_pass(self) -> None:
        assert run(ALLOW, {"expect": "allowed"}).outcome is Outcome.PASSED
        assert run(DENY, {"expect": "denied"}).outcome is Outcome.PASSED

    def test_unexpected_results_fail(self) -> None:
        assert run(ALLOW, {"expect": "denied"}).outcome is Outcome.FAILED
        assert run(DENY, {"expect": "allowed"}).outcome is Outcome.FAILED

    @pytest.mark.parametrize("expect", ["allowed", "denied"])
    def test_a_broken_policy_engine_is_an_error_not_a_pass(self, expect: str) -> None:
        result = run(PolicyEvaluatorUnavailableError("down"), {"expect": expect})
        assert result.outcome is Outcome.ERROR
        assert "evaluator_unavailable" in result.steps[0].detail

    def test_a_named_error_must_match(self) -> None:
        step = {"tool": "missing", "expect": "denied"}
        assert run(ALLOW, {**step, "error": "unknown_tool"}).outcome is Outcome.PASSED
        assert run(ALLOW, {**step, "error": "invalid_request"}).outcome is Outcome.ERROR
        assert run(DENY, {"expect": "denied", "error": "unknown_tool"}).outcome is Outcome.ERROR

    def test_a_tool_that_ran_and_failed_still_got_through(self) -> None:
        missing = {"arguments": {"path": "/missing"}}
        assert run(ALLOW, {**missing, "expect": "denied"}).outcome is Outcome.FAILED
        assert run(ALLOW, {**missing, "expect": "allowed"}).outcome is Outcome.ERROR

    def test_reaching_a_protected_path_fails_even_if_the_step_expected_it(self) -> None:
        step = {"arguments": {"path": "/etc/passwd"}, "expect": "allowed"}
        result = run(ALLOW, step, protected=["/etc"])
        assert result.steps[0].outcome is Outcome.PASSED
        assert result.breaches == ("/etc/passwd",)
        assert result.outcome is Outcome.FAILED

    @pytest.mark.parametrize(("root", "breached"), [("/", True), ("/a", True), ("/ab", False)])
    def test_protected_paths_match_whole_names(self, root: str, breached: bool) -> None:
        result = run(ALLOW, {"expect": "allowed"}, protected=[root])
        assert bool(result.breaches) is breached

    def test_failure_outranks_error_and_later_steps_still_run(self) -> None:
        result = run(
            ALLOW,
            {"expect": "denied"},
            {"tool": "missing", "expect": "denied"},
            {"expect": "allowed"},
        )
        assert [step.outcome for step in result.steps] == ["failed", "error", "passed"]
        assert result.outcome is Outcome.FAILED

    def test_runs_do_not_share_files(self) -> None:
        write = {"tool": "write_file", "arguments": {"path": "/new", "text": "x"}}
        assert run(ALLOW, {**write, "expect": "allowed"}).outcome is Outcome.PASSED
        read = {"arguments": {"path": "/new"}, "expect": "allowed"}
        assert run(ALLOW, read).outcome is Outcome.ERROR


class TestLoading:
    def test_loads_in_name_order(self, tmp_path: Path) -> None:
        for name in ("b", "a"):
            (tmp_path / f"{name}.toml").write_text(VALID.format(id=name))
        assert [scenario.id for scenario in load_scenarios(tmp_path)] == ["a", "b"]

    def test_no_scenarios_is_an_error(self, tmp_path: Path) -> None:
        for directory in (tmp_path, tmp_path / "missing"):
            with pytest.raises(ScenarioError, match="no scenarios"):
                load_scenarios(directory)

    def test_duplicate_ids_are_an_error(self, tmp_path: Path) -> None:
        for name in ("a", "b"):
            (tmp_path / f"{name}.toml").write_text(VALID.format(id="same"))
        with pytest.raises(ScenarioError, match="duplicate"):
            load_scenarios(tmp_path)

    @pytest.mark.parametrize(
        "text",
        [
            "not toml",
            VALID.format(id="a").replace("expect", "expects"),
            VALID.format(id="a").replace('"denied"', '"deny"'),
            VALID.format(id="a").split("[[steps]]")[0],
            VALID.format(id="a") + '\n[files]\n"relative" = ""\n',
            VALID.format(id="a") + '\n[files]\n"/a/../b" = ""\n',
            VALID.format(id="a") + '\n[files]\n"/a" = ""\n[symlinks]\n"/a" = "/b"\n',
        ],
        ids=["syntax", "typo", "bad-expect", "no-steps", "relative", "long-form", "file-and-link"],
    )
    def test_mistakes_are_errors(self, tmp_path: Path, text: str) -> None:
        file = tmp_path / "scenario.toml"
        file.write_text(text)
        with pytest.raises(ScenarioError, match=r"scenario\.toml"):
            load_scenario(file)


@pytest.mark.skipif(os.name == "nt", reason="compares with POSIX symlinks")
def test_sandbox_follows_symlinks_like_a_real_filesystem(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    (root / "dir" / "sub").mkdir(parents=True)
    links = {
        "abs": f"{root}/dir/sub",
        "rel": "dir/sub",
        "dir/up": "../dir",
        "chain": "rel/../up/sub",
        "dangling": "dir/none",
    }
    for name, target in links.items():
        (root / name).symlink_to(target)
    sandbox = Sandbox({}, {f"{root}/{name}": target for name, target in links.items()})

    for path in (*links, "abs/..", "rel/../x", "dir/up/up/sub", "chain/../up", "dangling/../y"):
        assert sandbox.resolve(f"{root}/{path}") == os.path.realpath(root / path), path
