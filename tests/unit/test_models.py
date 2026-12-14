from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentpolicylab.core.models import AuthorizationRequest, Decision, normalize_file_path
from tests.conftest import make_request


class TestNormalizeFilePath:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("/workspace/docs/a.md", "/workspace/docs/a.md"),
            ("/workspace/./docs//a.md", "/workspace/docs/a.md"),
            ("/workspace/docs/../src/app.py", "/workspace/src/app.py"),
            ("/workspace/docs/../../etc/passwd", "/etc/passwd"),
            ("/../../../etc/passwd", "/etc/passwd"),
            ("//etc/passwd", "/etc/passwd"),
            ("/workspace/docs/", "/workspace/docs"),
            ("/", "/"),
        ],
    )
    def test_normalises(self, raw: str, expected: str) -> None:
        assert normalize_file_path(raw) == expected

    @pytest.mark.parametrize("raw", ["workspace/a", "./a", "../etc/passwd", ""])
    def test_rejects_relative_paths(self, raw: str) -> None:
        with pytest.raises(ValueError, match="absolute"):
            normalize_file_path(raw)

    def test_rejects_backslashes(self) -> None:
        with pytest.raises(ValueError, match="backslash"):
            normalize_file_path("/workspace\\..\\etc\\passwd")


class TestAuthorizationRequest:
    def test_valid_request(self) -> None:
        request = make_request()
        assert request.to_policy_input() == {
            "agent": {"id": "research-agent"},
            "action": "file.read",
            "resource": {"type": "file", "id": "/workspace/docs/readme.md"},
            "context": {},
        }
        assert request.request_id

    def test_file_resource_is_normalised_before_policy(self) -> None:
        request = make_request(resource_id="/workspace/docs/../../etc/shadow")
        assert request.resource.id == "/etc/shadow"

    def test_non_file_resource_is_not_path_normalised(self) -> None:
        request = make_request(
            action="command.execute", resource_type="command", resource_id="pytest"
        )
        assert request.resource.id == "pytest"

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("agent", {"id": ""}),
            ("agent", {"id": "agent with spaces"}),
            ("agent", {"id": "../admin"}),
            ("agent", {"id": "a" * 200}),
            ("agent", {"id": "x", "roles": ["admin"]}),  # extra fields are forbidden
            ("action", "FILE.READ"),
            ("action", "file read"),
            ("action", ""),
            ("resource", {"type": "file", "id": "relative/path"}),
            ("resource", {"type": "file", "id": "/ok\x00/../etc/passwd"}),
            ("resource", {"type": "command", "id": "ls\n rm -rf /"}),
            ("resource", {"type": "File", "id": "/a"}),
            ("resource", {"type": "file", "id": "/" + "a" * 5000}),
            ("context", {"Environment": "dev"}),
            ("context", {"nested": {"role": "admin"}}),
            ("context", {"items": ["a", "b"]}),
            ("context", {f"k{i}": i for i in range(40)}),
            ("context", {"note": "x" * 2000}),
            ("context", {"score": float("nan")}),
        ],
    )
    def test_rejects_invalid_fields(self, field: str, value: object) -> None:
        payload: dict[str, object] = {
            "agent": {"id": "research-agent"},
            "action": "file.read",
            "resource": {"type": "file", "id": "/workspace/docs/a.md"},
            "context": {},
        }
        payload[field] = value
        with pytest.raises(ValidationError):
            AuthorizationRequest.model_validate(payload)

    def test_rejects_unknown_top_level_fields(self) -> None:
        with pytest.raises(ValidationError):
            AuthorizationRequest.model_validate(
                {
                    "agent": {"id": "a"},
                    "action": "file.read",
                    "resource": {"type": "file", "id": "/a"},
                    "allow": True,
                }
            )

    def test_strict_types_reject_coercion(self) -> None:
        with pytest.raises(ValidationError):
            AuthorizationRequest.model_validate(
                {
                    "agent": {"id": 123},
                    "action": "file.read",
                    "resource": {"type": "file", "id": "/a"},
                }
            )

    def test_is_immutable(self) -> None:
        request = make_request()
        with pytest.raises(ValidationError):
            request.action = "file.write"  # type: ignore[misc]


class TestDecision:
    def test_error_decision_cannot_allow(self) -> None:
        with pytest.raises(ValidationError):
            Decision(allow=True, evaluator="x", error="evaluation_failed")

    def test_denied_property(self) -> None:
        assert Decision(allow=False, evaluator="x").denied
        assert not Decision(allow=True, evaluator="x").denied
