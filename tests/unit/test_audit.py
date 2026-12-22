from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from agentpolicylab import Access, Authorizer, CallStatus, SqliteAuditLog, Tool, ToolGuard
from agentpolicylab.audit.sqlite import _hash_event
from agentpolicylab.core.errors import AuditError
from agentpolicylab.policy.base import EvaluationResult
from tests.conftest import ALLOW, DENY, FakeEvaluator

READ = Access("file.read", "file", "path")


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "audit.db"


@pytest.fixture
def log(path: Path) -> Iterator[SqliteAuditLog]:
    with SqliteAuditLog(path) as audit:
        yield audit


def make_guard(audit: Any, outcome: EvaluationResult = ALLOW, func: Any = None) -> ToolGuard:
    def read(path: str) -> str:
        return "file contents"

    return ToolGuard(
        Authorizer(FakeEvaluator(outcome)),
        agent_id="research-agent",
        tools=[Tool("read", func or read, (READ,))],
        context={"environment": "context-value"},
        resolve_path=lambda path: path,
        audit=audit,
    )


def add_calls(log: SqliteAuditLog, count: int) -> None:
    guard = make_guard(log, DENY)
    for number in range(count):
        guard.call("read", {"path": f"/file-{number}"})


def tamper(path: Path, *statements: str) -> None:
    """Edit the file the way someone with write access could."""
    connection = sqlite3.connect(path)
    connection.execute("DROP TRIGGER events_no_update")
    connection.execute("DROP TRIGGER events_no_delete")
    for statement in statements:
        connection.execute(statement)
    connection.commit()
    connection.close()


class TestRecording:
    def test_allowed_call(self, log: SqliteAuditLog) -> None:
        result = make_guard(log).call("read", {"path": "/docs/../docs/a.md"})
        decided, finished = log.events()

        assert decided.kind == "call.decided"
        assert decided.call_id == finished.call_id == result.call_id
        assert decided.payload["agent_id"] == "research-agent"
        assert decided.payload["allowed"] is True
        (check,) = decided.payload["checks"]
        assert check["resource_id"] == "/docs/a.md"
        assert check["matched_grants"] == ["read-docs"]
        assert check["decision_id"] == result.decisions[0].decision_id
        assert finished.payload == {"status": "succeeded", "error": None}
        assert log.unfinished_calls() == []

    def test_denied_call(self, log: SqliteAuditLog) -> None:
        make_guard(log, DENY).call("read", {"path": "/a"})
        (event,) = log.events()
        assert event.payload["allowed"] is False
        assert event.payload["checks"][0]["reasons"] == ["nope"]

    def test_failed_tool(self, log: SqliteAuditLog) -> None:
        def broken(path: str) -> None:
            raise OSError("token=hunter2")

        make_guard(log, func=broken).call("read", {"path": "/a"})
        assert log.events()[1].payload == {"status": "failed", "error": "tool_failed"}

    def test_decision_is_stored_before_the_tool_runs(self, log: SqliteAuditLog) -> None:
        seen: list[str] = []

        def look(path: str) -> None:
            seen.extend(log.unfinished_calls())

        result = make_guard(log, func=look).call("read", {"path": "/a"})
        assert seen == [result.call_id]

    def test_interrupted_call_is_listed_as_unfinished(self, log: SqliteAuditLog) -> None:
        def interrupted(path: str) -> None:
            raise KeyboardInterrupt

        with pytest.raises(KeyboardInterrupt):
            make_guard(log, func=interrupted).call("read", {"path": "/a"})
        assert len(log.unfinished_calls()) == 1

    def test_untrusted_and_private_values_are_not_stored(
        self, log: SqliteAuditLog, path: Path
    ) -> None:
        def broken(path: str) -> None:
            raise OSError("secret-exception")

        make_guard(log).call("read", {"path": "/a"})
        make_guard(log, func=broken).call("read", {"path": "/a"})
        make_guard(log).call("secret-tool", {})
        make_guard(log).call("read", {"path": "/a", "secret-argument": "secret-value"})
        make_guard(log).call("read", {"path": "secret-relative-path"})

        stored = path.read_bytes()
        for value in (b"secret-", b"file contents", b"context-value"):
            assert value not in stored
        assert log.events()[-1].payload["checks"][0]["resource_id"] is None


class TestFailClosed:
    def test_tool_does_not_run_when_the_decision_cannot_be_stored(
        self, log: SqliteAuditLog
    ) -> None:
        ran: list[str] = []
        guard = make_guard(log, func=lambda path: ran.append(path))
        log.close()
        result = guard.call("read", {"path": "/a"})
        assert result.status is CallStatus.DENIED
        assert result.error == "audit_failed"
        assert ran == []

    def test_missing_ending_is_reported(self, log: SqliteAuditLog) -> None:
        def close_log(path: str) -> str:
            log.close()
            return "done"

        result = make_guard(log, func=close_log).call("read", {"path": "/a"})
        assert result.status is CallStatus.SUCCEEDED
        assert result.value == "done"
        assert result.error == "audit_failed"

    def test_locked_file_is_an_error(self, path: Path) -> None:
        with SqliteAuditLog(path, timeout=0.05) as log:
            other = sqlite3.connect(path, isolation_level=None)
            other.execute("BEGIN IMMEDIATE")
            with pytest.raises(AuditError):
                log.call_finished(call_id="x", status="succeeded", error=None)
            other.close()
            log.call_finished(call_id="x", status="succeeded", error=None)


class TestFile:
    def test_reopening_continues_the_chain(self, path: Path) -> None:
        for _ in range(2):
            with SqliteAuditLog(path) as log:
                add_calls(log, 2)
        with SqliteAuditLog(path) as log:
            assert log.verify().ok
            assert log.verify().events == 4

    @pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
    def test_only_the_owner_can_read_it(self, log: SqliteAuditLog, path: Path) -> None:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    def test_other_files_are_refused(self, tmp_path: Path) -> None:
        database = tmp_path / "other.db"
        connection = sqlite3.connect(database)
        connection.execute("CREATE TABLE notes (text)")
        connection.close()
        text = tmp_path / "notes.txt"
        text.write_text("not a database, just some notes that should be left alone")
        before = text.read_bytes()

        for file in (database, text, tmp_path / "missing" / "audit.db"):
            with pytest.raises(AuditError):
                SqliteAuditLog(file)
        assert text.read_bytes() == before

    def test_threads_and_connections_share_one_chain(self, path: Path) -> None:
        with (
            SqliteAuditLog(path, timeout=30) as first,
            SqliteAuditLog(path, timeout=30) as second,
            ThreadPoolExecutor(8) as pool,
        ):
            list(pool.map(lambda log: add_calls(log, 5), [first, second] * 4))
            assert first.verify().ok
            assert first.verify().events == 40


class TestVerify:
    def test_empty_log(self, log: SqliteAuditLog) -> None:
        check = log.verify()
        assert check.ok
        assert check.events == 0
        assert log.verify(known_head=check.head).ok

    def test_rows_cannot_be_changed_by_accident(self, log: SqliteAuditLog, path: Path) -> None:
        add_calls(log, 1)
        connection = sqlite3.connect(path)
        for statement in ("UPDATE events SET kind = 'x'", "DELETE FROM events"):
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                connection.execute(statement)
        connection.close()

    @pytest.mark.parametrize(
        ("statements", "broken_at"),
        [
            (["UPDATE events SET payload = replace(payload, 'false', 'true') WHERE seq = 2"], 2),
            (["UPDATE events SET recorded_at = '2020-01-01' WHERE seq = 3"], 3),
            (["DELETE FROM events WHERE seq = 2"], 2),
            (["UPDATE events SET payload = x'ff' WHERE seq = 2"], 2),
            (["DELETE FROM events WHERE seq = 1"], 1),
            (["DELETE FROM events WHERE seq = 2", "UPDATE events SET seq = 2 WHERE seq = 3"], 2),
        ],
        ids=["payload", "time", "blob", "delete-middle", "delete-first", "renumber"],
    )
    def test_tampering_is_found(
        self, log: SqliteAuditLog, path: Path, statements: list[str], broken_at: int
    ) -> None:
        add_calls(log, 4)
        tamper(path, *statements)
        check = log.verify()
        assert not check.ok
        assert check.broken_at == broken_at

    def test_editing_an_event_and_fixing_only_its_own_hash_is_found(
        self, log: SqliteAuditLog, path: Path
    ) -> None:
        add_calls(log, 3)
        connection = sqlite3.connect(path)
        connection.execute("DROP TRIGGER events_no_update")
        row = list(connection.execute("SELECT * FROM events WHERE seq = 2").fetchone())
        row[4] = row[4].replace("file-1", "file-9")
        connection.execute(
            "UPDATE events SET payload = ?, hash = ? WHERE seq = 2",
            (row[4], _hash_event(*row[:6])),
        )
        connection.commit()
        connection.close()
        check = log.verify()
        assert not check.ok
        assert check.broken_at == 3

    def test_cut_off_end_needs_a_known_head(self, log: SqliteAuditLog, path: Path) -> None:
        add_calls(log, 3)
        head = log.verify().head
        add_calls(log, 1)
        assert log.verify(known_head=head).ok

        tamper(path, "DELETE FROM events WHERE seq >= 3")
        assert log.verify().ok
        assert not log.verify(known_head=head).ok
