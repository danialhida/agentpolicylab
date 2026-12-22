"""Both evaluators against a real OPA and the reference policy."""

from __future__ import annotations

import socket
import subprocess
import time
import urllib.request
from collections.abc import Iterator

import pytest

from agentpolicylab import Access, SqliteAuditLog, Tool, ToolGuard
from agentpolicylab.policy.authorizer import Authorizer
from agentpolicylab.policy.bundle import PolicyBundle
from agentpolicylab.policy.opa import OpaCliEvaluator, OpaHttpEvaluator
from tests.conftest import POLICY_DIR, make_request

pytestmark = pytest.mark.opa


@pytest.fixture
def cli(opa_binary: str) -> Authorizer:
    return Authorizer(OpaCliEvaluator(PolicyBundle.load(POLICY_DIR), opa_binary=opa_binary))


@pytest.fixture
def http(opa_binary: str) -> Iterator[Authorizer]:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    files = [str(POLICY_DIR / name) for name in ("authz.rego", "data.json")]
    server = subprocess.Popen(
        [opa_binary, "run", "--server", "--addr", address, "--log-level", "error", *files]
    )
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://{address}/health", timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("OPA server did not start")
        yield Authorizer(OpaHttpEvaluator(f"http://{address}"))
    finally:
        server.terminate()
        server.wait(timeout=10)


@pytest.mark.parametrize("kind", ["cli", "http"])
def test_allow_and_deny(kind: str, request: pytest.FixtureRequest) -> None:
    authorizer: Authorizer = request.getfixturevalue(kind)

    allowed = authorizer.authorize(make_request())
    assert allowed.allow is True
    assert allowed.matched_grants == ("read-docs",)
    assert allowed.policy_version == "2026-12-14.1"

    denied = authorizer.authorize(make_request(resource_id="/workspace/docs-private/key.pem"))
    assert denied.allow is False
    assert denied.error is None


def test_cli_decision_records_the_policy_digest(cli: Authorizer) -> None:
    assert cli.authorize(make_request()).policy_digest == PolicyBundle.load(POLICY_DIR).digest


def test_broken_policy_is_denied(tmp_path_factory: pytest.TempPathFactory, opa_binary: str) -> None:
    policy = tmp_path_factory.mktemp("policy")
    (policy / "authz.rego").write_text("package agentpolicylab.authz\n\nallow if {")
    evaluator = OpaCliEvaluator.from_directory(policy, opa_binary=opa_binary)
    decision = Authorizer(evaluator).authorize(make_request())
    assert decision.allow is False
    assert decision.error == "evaluation_failed"


def test_guarded_call_is_audited_with_the_policy_version(
    cli: Authorizer, tmp_path_factory: pytest.TempPathFactory
) -> None:
    tool = Tool("read", lambda path: "contents", (Access("file.read", "file", "path"),))
    with SqliteAuditLog(tmp_path_factory.mktemp("audit") / "audit.db") as audit:
        guard = ToolGuard(
            cli,
            agent_id="research-agent",
            tools=[tool],
            resolve_path=lambda path: path,
            audit=audit,
        )
        guard.call("read", {"path": "/workspace/docs/readme.md"})
        guard.call("read", {"path": "/etc/passwd"})
        events = audit.events()
        assert audit.verify().ok

    assert [event.kind for event in events] == ["call.decided", "call.finished", "call.decided"]
    assert events[0].payload["checks"][0]["policy_version"] == "2026-12-14.1"
    assert events[2].payload["allowed"] is False
