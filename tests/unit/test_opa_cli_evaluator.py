"""Tests for OpaCliEvaluator's process handling, using a stand-in ``opa`` script.

These exercise the real subprocess code path (argument building, stdin input,
exit codes, output parsing, timeouts, environment scrubbing) without needing
OPA itself. Real OPA behaviour is covered in tests/integration.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import textwrap
from pathlib import Path

import pytest

from agentpolicylab.policy.authorizer import Authorizer
from agentpolicylab.policy.bundle import PolicyBundle
from agentpolicylab.policy.opa import OpaCliEvaluator
from tests.conftest import POLICY_DIR, make_request

pytestmark = pytest.mark.skipif(os.name == "nt", reason="fake opa script uses a POSIX shebang")


def _fake_opa(tmp_path: Path, body: str) -> str:
    """Create an executable Python script that pretends to be ``opa``."""
    script = tmp_path / "opa"
    script.write_text(f"#!{sys.executable}\n" + textwrap.dedent(body))
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def _eval_output(value: object) -> str:
    return json.dumps({"result": [{"expressions": [{"value": value, "text": "q"}]}]})


@pytest.fixture
def bundle() -> PolicyBundle:
    return PolicyBundle.load(POLICY_DIR)


def test_successful_evaluation_and_argv(tmp_path: Path, bundle: PolicyBundle) -> None:
    record = tmp_path / "record.json"
    decision = {"allow": True, "reasons": ["ok"], "matched_grants": ["read-docs"]}
    opa = _fake_opa(
        tmp_path,
        f"""
        import json, os, sys
        json.dump({{"argv": sys.argv[1:], "stdin": sys.stdin.read(), "env": dict(os.environ)}},
                  open({str(record)!r}, "w"))
        print({_eval_output(decision)!r})
        """,
    )
    result = OpaCliEvaluator(bundle, opa_binary=opa).evaluate(make_request())

    assert result.allow is True
    assert result.policy_digest == bundle.digest
    seen = json.loads(record.read_text())
    assert seen["argv"][:4] == ["eval", "--format", "json", "--stdin-input"]
    assert seen["argv"][-1] == "data.agentpolicylab.authz.decision"
    assert seen["argv"].count("--data") == len(bundle.files)
    assert json.loads(seen["stdin"])["agent"] == {"id": "research-agent"}


def test_environment_secrets_are_not_passed_to_opa(
    tmp_path: Path, bundle: PolicyBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-not-leak")
    record = tmp_path / "env.json"
    opa = _fake_opa(
        tmp_path,
        f"""
        import json, os
        json.dump(dict(os.environ), open({str(record)!r}, "w"))
        print({_eval_output({"allow": False})!r})
        """,
    )
    OpaCliEvaluator(bundle, opa_binary=opa).evaluate(make_request())
    env = json.loads(record.read_text())
    assert "OPENAI_API_KEY" not in env
    assert set(env) <= {"PATH", "LC_CTYPE", "PWD", "SHLVL", "_"}


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (
            'import sys; print(\'{"errors": [{"message": "rego_parse_error"}]}\'); sys.exit(1)',
            "evaluation_failed",
        ),
        ("print('not json')", "evaluation_failed"),
        ("print('{\"result\": []}')", "policy_not_found"),
        ("print('{}')", "policy_not_found"),
        (f"print({_eval_output({'allow': 'true'})!r})", "evaluation_failed"),
        (f"print({_eval_output(True)!r})", "evaluation_failed"),
        ("import time; time.sleep(5)", "evaluation_failed"),
    ],
    ids=["exit-1", "bad-json", "undefined", "empty", "string-allow", "bare-bool", "timeout"],
)
def test_failures_are_denied(tmp_path: Path, bundle: PolicyBundle, body: str, code: str) -> None:
    opa = _fake_opa(tmp_path, body)
    evaluator = OpaCliEvaluator(bundle, opa_binary=opa, timeout=1.0)
    decision = Authorizer(evaluator).authorize(make_request())
    assert decision.allow is False
    assert decision.error == code


def test_missing_binary_is_denied(bundle: PolicyBundle) -> None:
    evaluator = OpaCliEvaluator(bundle, opa_binary="definitely-not-opa-binary")
    decision = Authorizer(evaluator).authorize(make_request())
    assert decision.allow is False
    assert decision.error == "evaluator_unavailable"


def test_invalid_package_name_is_rejected(bundle: PolicyBundle) -> None:
    with pytest.raises(ValueError, match="package"):
        OpaCliEvaluator(bundle, package="x; rm -rf /")
