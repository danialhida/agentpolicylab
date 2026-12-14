"""Loading policy files from disk and computing a content digest.

A :class:`PolicyBundle` is an immutable, in-memory snapshot of a policy
directory. Evaluators run against the snapshot's bytes, not the files on disk,
so the digest recorded on a decision is the digest of exactly what was
evaluated, even if someone edits the files mid-run.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from agentpolicylab.core.errors import PolicyNotFoundError

POLICY_SUFFIXES = (".rego", ".json")
MAX_POLICY_FILE_BYTES = 1_000_000


@dataclass(frozen=True, slots=True)
class PolicyFile:
    relative_path: str
    content: bytes


@dataclass(frozen=True, slots=True)
class PolicyBundle:
    root: Path
    files: tuple[PolicyFile, ...]
    digest: str

    @classmethod
    def load(cls, root: str | Path) -> PolicyBundle:
        """Read every ``.rego`` and ``.json`` file under ``root``.

        Rego unit tests (``*_test.rego``) are skipped because they are not part
        of the deployed policy. Symlinks are refused so a policy directory
        cannot silently pull in files from elsewhere.
        """
        root_path = Path(root)
        if not root_path.is_dir():
            raise PolicyNotFoundError(f"policy directory not found: {root_path}")

        files: list[PolicyFile] = []
        for path in sorted(root_path.rglob("*")):
            if path.suffix not in POLICY_SUFFIXES or path.name.endswith("_test.rego"):
                continue
            if path.is_symlink():
                raise PolicyNotFoundError(f"refusing to load symlinked policy file: {path}")
            if not path.is_file():
                continue
            if path.stat().st_size > MAX_POLICY_FILE_BYTES:
                raise PolicyNotFoundError(f"policy file too large: {path}")
            files.append(
                PolicyFile(
                    relative_path=path.relative_to(root_path).as_posix(),
                    content=path.read_bytes(),
                )
            )

        if not any(f.relative_path.endswith(".rego") for f in files):
            raise PolicyNotFoundError(f"no .rego policy files found in {root_path}")

        return cls(root=root_path, files=tuple(files), digest=_digest(files))


def _digest(files: list[PolicyFile]) -> str:
    hasher = hashlib.sha256()
    for policy_file in files:
        name = policy_file.relative_path.encode()
        # Length-prefix each field so that file boundaries are unambiguous.
        hasher.update(len(name).to_bytes(8, "big"))
        hasher.update(name)
        hasher.update(len(policy_file.content).to_bytes(8, "big"))
        hasher.update(policy_file.content)
    return "sha256:" + hasher.hexdigest()
