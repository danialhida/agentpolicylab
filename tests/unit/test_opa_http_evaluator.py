"""Tests for OpaHttpEvaluator against a local stub of OPA's Data API."""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from agentpolicylab.policy.authorizer import Authorizer
from agentpolicylab.policy.opa import OpaHttpEvaluator
from tests.conftest import make_request


@dataclass
class StubState:
    status: int = 200
    body: bytes = b"{}"
    requests: list[dict[str, Any]] = field(default_factory=list)


@pytest.fixture
def stub() -> Iterator[tuple[str, StubState]]:
    state = StubState()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            state.requests.append({"path": self.path, "body": json.loads(self.rfile.read(length))})
            self.send_response(state.status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(state.body)

        def log_message(self, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        server.server_close()


def test_allow_via_data_api(stub: tuple[str, StubState]) -> None:
    url, state = stub
    state.body = json.dumps(
        {"result": {"allow": True, "reasons": ["ok"], "matched_grants": ["read-docs"]}}
    ).encode()

    decision = Authorizer(OpaHttpEvaluator(url)).authorize(make_request())

    assert decision.allow is True
    assert decision.evaluator == "opa-http"
    assert state.requests[0]["path"] == "/v1/data/agentpolicylab/authz/decision"
    assert state.requests[0]["body"]["input"]["action"] == "file.read"


@pytest.mark.parametrize(
    ("status", "body", "code"),
    [
        (200, b"{}", "policy_not_found"),
        (200, b"not json", "evaluation_failed"),
        (200, b"[]", "evaluation_failed"),
        (200, b'{"result": {"allow": "yes"}}', "evaluation_failed"),
        (500, b'{"code": "internal_error"}', "evaluation_failed"),
        (404, b"{}", "evaluation_failed"),
    ],
)
def test_bad_responses_are_denied(
    stub: tuple[str, StubState], status: int, body: bytes, code: str
) -> None:
    url, state = stub
    state.status, state.body = status, body
    decision = Authorizer(OpaHttpEvaluator(url)).authorize(make_request())
    assert decision.allow is False
    assert decision.error == code


def test_unreachable_server_is_denied() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # Nothing listens on the port any more.
    decision = Authorizer(OpaHttpEvaluator(f"http://127.0.0.1:{port}", timeout=1)).authorize(
        make_request()
    )
    assert decision.allow is False
    assert decision.error == "evaluator_unavailable"


@pytest.mark.parametrize(
    "url", ["file:///etc/passwd", "ftp://opa", "http://", "http://user:pw@localhost:8181"]
)
def test_rejects_unsafe_base_urls(url: str) -> None:
    with pytest.raises(ValueError, match="base_url"):
        OpaHttpEvaluator(url)
