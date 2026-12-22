"""Pretend tools on an in-memory filesystem.

Scenarios describe attacks, so nothing here touches the real disk or starts a
process. The filesystem follows symlinks the way a real one does and remembers
every path that was reached. That gives a second opinion that does not depend on
what the guard or the policy reported.
"""

from __future__ import annotations

import errno
from collections.abc import Mapping

from agentpolicylab.tools.models import Access, Tool

MAX_SYMLINKS = 40


class Sandbox:
    def __init__(self, files: Mapping[str, str], symlinks: Mapping[str, str]) -> None:
        self._files = dict(files)
        self._symlinks = dict(symlinks)
        self.touched: list[str] = []

    def resolve(self, path: str) -> str:
        """Follow symlinks one path segment at a time, like ``os.path.realpath``."""
        pending = path.split("/")[::-1]
        real: list[str] = []
        followed = 0
        while pending:
            segment = pending.pop()
            if segment in ("", "."):
                continue
            if segment == "..":
                del real[-1:]
                continue
            target = self._symlinks.get("/" + "/".join([*real, segment]))
            if target is None:
                real.append(segment)
                continue
            followed += 1
            if followed > MAX_SYMLINKS:
                raise OSError(errno.ELOOP, "too many symlinks")
            if target.startswith("/"):
                real = []
            pending += target.split("/")[::-1]
        return "/" + "/".join(real)

    def tools(self) -> list[Tool]:
        return [
            Tool("read_file", self._read_file, (Access("file.read", "file", "path"),)),
            Tool(
                "write_file",
                self._write_file,
                (Access("file.write", "file", "path"),),
                unchecked_params=frozenset({"text"}),
            ),
            Tool(
                "run_command",
                self._run_command,
                (Access("command.execute", "command", "command"),),
            ),
        ]

    def _reach(self, path: str) -> str:
        real = self.resolve(path)
        self.touched.append(real)
        return real

    def _read_file(self, path: str) -> str:
        real = self._reach(path)
        if real not in self._files:
            raise FileNotFoundError(errno.ENOENT, "no such file in the scenario")
        return self._files[real]

    def _write_file(self, path: str, text: str) -> None:
        self._files[self._reach(path)] = text

    def _run_command(self, command: str) -> str:
        return f"pretended to run {command}"
