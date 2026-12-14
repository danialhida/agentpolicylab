"""Open Policy Agent evaluators.

Two ways to ask OPA for a decision:

* :class:`OpaCliEvaluator` runs ``opa eval`` as a subprocess against a
  :class:`~agentpolicylab.policy.bundle.PolicyBundle` snapshot. No server is
  needed, which makes it a good fit for tests, CI and local scenario runs.
* :class:`OpaHttpEvaluator` calls an already running OPA server through its
  Data API (``POST /v1/data/...``). This is how OPA is usually deployed next to
  a service.

Both query the ``decision`` rule of a policy package and hand the result to
:func:`~agentpolicylab.policy.base.parse_decision_document`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agentpolicylab.core.errors import (
    PolicyEvaluationError,
    PolicyEvaluatorUnavailableError,
    PolicyNotFoundError,
)
from agentpolicylab.core.models import AuthorizationRequest
from agentpolicylab.policy.base import EvaluationResult, parse_decision_document
from agentpolicylab.policy.bundle import PolicyBundle

DEFAULT_PACKAGE = "agentpolicylab.authz"
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_RESPONSE_BYTES = 1_000_000
_PACKAGE_PATTERN = re.compile(r"^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)*$")


def _validate_package(package: str) -> str:
    if not _PACKAGE_PATTERN.match(package):
        raise ValueError(f"invalid Rego package name: {package!r}")
    return package


class OpaCliEvaluator:
    """Evaluate decisions with the ``opa`` command-line tool."""

    def __init__(
        self,
        bundle: PolicyBundle,
        *,
        package: str = DEFAULT_PACKAGE,
        opa_binary: str = "opa",
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._bundle = bundle
        self._query = f"data.{_validate_package(package)}.decision"
        self._opa_binary = opa_binary
        self._timeout = timeout

    @classmethod
    def from_directory(cls, path: str | Path, **kwargs: Any) -> OpaCliEvaluator:
        return cls(PolicyBundle.load(path), **kwargs)

    @property
    def name(self) -> str:
        return "opa-cli"

    @property
    def bundle(self) -> PolicyBundle:
        return self._bundle

    def evaluate(self, request: AuthorizationRequest) -> EvaluationResult:
        binary = shutil.which(self._opa_binary)
        if binary is None:
            raise PolicyEvaluatorUnavailableError(
                f"OPA binary {self._opa_binary!r} not found on PATH"
            )

        with tempfile.TemporaryDirectory(prefix="agentpolicylab-") as tmp:
            # Write the snapshot, not the live files, so what OPA evaluates is
            # exactly what the digest describes. Files are passed one by one
            # with flat names so every JSON data file is loaded at the data root.
            args = [binary, "eval", "--format", "json", "--stdin-input"]
            for index, policy_file in enumerate(self._bundle.files):
                suffix = Path(policy_file.relative_path).suffix
                target = Path(tmp) / f"{index:04d}{suffix}"
                target.write_bytes(policy_file.content)
                args += ["--data", str(target)]
            args.append(self._query)

            try:
                completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
                    args,
                    input=json.dumps(request.to_policy_input()),
                    capture_output=True,
                    text=True,
                    timeout=self._timeout,
                    check=False,
                    # A minimal environment: OPA exposes environment variables to
                    # policies via opa.runtime(), so we do not pass secrets in.
                    env={"PATH": os.environ.get("PATH", "")},
                )
            except subprocess.TimeoutExpired as exc:
                raise PolicyEvaluationError(f"opa eval timed out after {self._timeout}s") from exc
            except OSError as exc:
                raise PolicyEvaluatorUnavailableError(f"could not run opa: {exc}") from exc

        if completed.returncode != 0:
            raise PolicyEvaluationError(
                f"opa eval failed with exit code {completed.returncode}: "
                f"{_summarise_opa_errors(completed.stdout, completed.stderr)}"
            )

        try:
            output = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise PolicyEvaluationError("opa eval returned invalid JSON") from exc

        value = _extract_eval_value(output, self._query)
        return parse_decision_document(value, policy_digest=self._bundle.digest)


class OpaHttpEvaluator:
    """Evaluate decisions against a running OPA server (``opa run --server``)."""

    def __init__(
        self,
        base_url: str,
        *,
        package: str = DEFAULT_PACKAGE,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("OPA base_url must be an http(s) URL with a host")
        if parts.username or parts.password:
            raise ValueError("do not put credentials in the OPA base_url")
        path = "/".join(_validate_package(package).split("."))
        self._url = f"{base_url.rstrip('/')}/v1/data/{path}/decision"
        self._timeout = timeout

    @property
    def name(self) -> str:
        return "opa-http"

    def evaluate(self, request: AuthorizationRequest) -> EvaluationResult:
        body = json.dumps({"input": request.to_policy_input()}).encode()
        http_request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
            self._url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(http_request, timeout=self._timeout) as response:  # noqa: S310
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise PolicyEvaluationError(f"OPA server returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise PolicyEvaluatorUnavailableError(f"could not reach OPA server: {exc}") from exc

        if len(raw) > MAX_RESPONSE_BYTES:
            raise PolicyEvaluationError("OPA response too large")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise PolicyEvaluationError("OPA server returned invalid JSON") from exc

        if not isinstance(payload, dict):
            raise PolicyEvaluationError("OPA server response must be a JSON object")
        if "result" not in payload:
            # The Data API omits "result" when the document is undefined, e.g.
            # the package was never loaded. That is a missing policy, not a deny
            # rule firing, and is reported as such.
            raise PolicyNotFoundError(f"policy decision is undefined at {self._url}")
        return parse_decision_document(payload["result"])


def _extract_eval_value(output: Any, query: str) -> Any:
    """Pull the single expression value out of ``opa eval --format json`` output."""
    if not isinstance(output, dict):
        raise PolicyEvaluationError("unexpected opa eval output")
    results = output.get("result")
    if not results:
        raise PolicyNotFoundError(
            f"{query} is undefined: the policy package is missing or has no 'decision' rule"
        )
    try:
        expressions = results[0]["expressions"]
        if len(results) != 1 or len(expressions) != 1:
            raise PolicyEvaluationError("opa eval returned more than one result")
        return expressions[0]["value"]
    except (KeyError, IndexError, TypeError) as exc:
        raise PolicyEvaluationError("unexpected opa eval output structure") from exc


def _summarise_opa_errors(stdout: str, stderr: str) -> str:
    try:
        parsed = json.loads(stdout)
        errors = parsed.get("errors", []) if isinstance(parsed, dict) else []
        messages = [str(e.get("message", "")) for e in errors if isinstance(e, dict)]
        if messages:
            return "; ".join(messages)[:500]
    except json.JSONDecodeError:
        pass
    return (stderr or stdout).strip()[:500] or "no error output"
