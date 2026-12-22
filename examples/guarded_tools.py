"""Put a guard between an agent and its tools.

The tool calls below stand in for what a model might ask for. The files live in
a dictionary, so nothing on your disk is touched.

    uv run python examples/guarded_tools.py
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from agentpolicylab import Access, Authorizer, CallStatus, OpaCliEvaluator, Tool, ToolGuard

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies" / "authz"

FILES = {
    "/workspace/docs/readme.md": "Welcome to the project.",
    "/etc/passwd": "root:x:0:0",
}


def read_file(path: str) -> str:
    return FILES[path]


def write_file(path: str, text: str) -> int:
    FILES[path] = text
    return len(text)


TOOLS = [
    Tool("read_file", read_file, (Access("file.read", "file", "path"),)),
    Tool(
        "write_file",
        write_file,
        (Access("file.write", "file", "path"),),
        unchecked_params=frozenset({"text"}),
    ),
]

CALLS: list[tuple[str, dict[str, Any], CallStatus]] = [
    ("read_file", {"path": "/workspace/docs/readme.md"}, CallStatus.SUCCEEDED),
    ("read_file", {"path": "/workspace/docs/../../etc/passwd"}, CallStatus.DENIED),
    ("write_file", {"path": "/workspace/docs/readme.md", "text": "hacked"}, CallStatus.DENIED),
    ("delete_file", {"path": "/workspace/docs/readme.md"}, CallStatus.DENIED),
]


def main() -> int:
    guard = ToolGuard(
        Authorizer(OpaCliEvaluator.from_directory(POLICY_DIR)),
        agent_id="research-agent",
        tools=TOOLS,
        resolve_path=lambda path: path,  # the files are not on a real disk
    )
    unexpected = 0
    for name, arguments, expected in CALLS:
        result = guard.call(name, arguments)
        ok = result.status is expected
        unexpected += not ok
        note = "" if ok else "   <-- unexpected"
        print(f"{result.status.upper():<9}  {name} {arguments['path']}{note}")
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
