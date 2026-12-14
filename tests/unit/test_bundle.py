from __future__ import annotations

import os
from pathlib import Path

import pytest

from agentpolicylab.core.errors import PolicyNotFoundError
from agentpolicylab.policy.bundle import PolicyBundle
from tests.conftest import POLICY_DIR


def _write(root: Path, name: str, content: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_loads_reference_policy_and_skips_rego_tests() -> None:
    bundle = PolicyBundle.load(POLICY_DIR)
    names = [f.relative_path for f in bundle.files]
    assert names == ["authz.rego", "data.json"]
    assert bundle.digest.startswith("sha256:")


def test_digest_is_stable_and_content_sensitive(tmp_path: Path) -> None:
    _write(tmp_path, "p.rego", "package x\n")
    _write(tmp_path, "data.json", "{}")
    first = PolicyBundle.load(tmp_path).digest
    assert PolicyBundle.load(tmp_path).digest == first

    _write(tmp_path, "data.json", '{"a": 1}')
    assert PolicyBundle.load(tmp_path).digest != first


def test_digest_depends_on_file_names(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    _write(a, "one.rego", "package x\n")
    _write(b, "two.rego", "package x\n")
    assert PolicyBundle.load(a).digest != PolicyBundle.load(b).digest


def test_missing_directory_raises(tmp_path: Path) -> None:
    with pytest.raises(PolicyNotFoundError):
        PolicyBundle.load(tmp_path / "does-not-exist")


def test_directory_without_rego_raises(tmp_path: Path) -> None:
    _write(tmp_path, "data.json", "{}")
    _write(tmp_path, "only_test.rego", "package x_test\n")
    with pytest.raises(PolicyNotFoundError, match=r"no \.rego"):
        PolicyBundle.load(tmp_path)


@pytest.mark.skipif(os.name == "nt", reason="symlinks need extra privileges on Windows")
def test_symlinked_policy_files_are_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside.rego"
    outside.write_text("package evil\n")
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    _write(policy_dir, "real.rego", "package x\n")
    (policy_dir / "linked.rego").symlink_to(outside)
    with pytest.raises(PolicyNotFoundError, match="symlink"):
        PolicyBundle.load(policy_dir)


def test_snapshot_is_independent_of_later_file_changes(tmp_path: Path) -> None:
    _write(tmp_path, "p.rego", "package x\n")
    bundle = PolicyBundle.load(tmp_path)
    _write(tmp_path, "p.rego", "package y\n")
    assert bundle.files[0].content == b"package x\n"
