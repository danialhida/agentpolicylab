"""An append-only audit log in a SQLite file.

Every event stores the hash of the event before it. Editing, removing or
reordering events breaks the chain, and :meth:`SqliteAuditLog.verify` reports
where. The chain has no secret key, so it does not stop someone who can write to
the file from rebuilding all of it. To catch that, or events cut off the end,
keep a copy of :attr:`ChainCheck.head` somewhere else and pass it to ``verify``.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any

from agentpolicylab.audit.base import AccessCheck
from agentpolicylab.core.errors import AuditError

SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64
KIND_DECIDED = "call.decided"
KIND_FINISHED = "call.finished"

_SCHEMA = (
    """
    CREATE TABLE events (
        seq INTEGER PRIMARY KEY,
        recorded_at TEXT NOT NULL,
        kind TEXT NOT NULL,
        call_id TEXT NOT NULL,
        payload TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        hash TEXT NOT NULL
    )
    """,
    "CREATE UNIQUE INDEX events_call ON events (call_id, kind)",
    # These stop accidents, not attackers: whoever can write to the file can
    # drop a trigger. The hash chain is what makes a change visible.
    """
    CREATE TRIGGER events_no_update BEFORE UPDATE ON events
    BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END
    """,
    """
    CREATE TRIGGER events_no_delete BEFORE DELETE ON events
    BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END
    """,
    f"PRAGMA user_version = {SCHEMA_VERSION}",
)
_COLUMNS = "seq, recorded_at, kind, call_id, payload, prev_hash, hash"


@dataclass(frozen=True, slots=True)
class AuditEvent:
    seq: int
    recorded_at: str
    kind: str
    call_id: str
    payload: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ChainCheck:
    """The result of checking the hash chain.

    ``head`` is the hash of the last intact event. ``broken_at`` is the position
    of the first event that does not fit, if there is one.
    """

    ok: bool
    events: int
    head: str
    broken_at: int | None = None


class SqliteAuditLog:
    """Write tool-call events to a SQLite file, creating it if needed.

    One instance can be shared between threads, and several processes can write
    to the same file.
    """

    def __init__(self, path: str | Path, *, timeout: float = 5.0) -> None:
        self._lock = threading.Lock()
        try:
            # Create the file ourselves so that only its owner can read it.
            os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
            self._connection = sqlite3.connect(
                path, timeout=timeout, isolation_level=None, check_same_thread=False
            )
        except (OSError, sqlite3.Error) as exc:
            raise AuditError(f"could not open the audit log: {exc}") from exc
        try:
            self._prepare()
        except BaseException:
            self._connection.close()
            raise

    def __enter__(self) -> SqliteAuditLog:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def call_decided(
        self,
        *,
        call_id: str,
        agent_id: str,
        tool: str,
        allowed: bool,
        error: str | None,
        checks: Sequence[AccessCheck],
    ) -> None:
        payload = {
            "agent_id": agent_id,
            "tool": tool,
            "allowed": allowed,
            "error": error,
            "checks": [_describe_check(check) for check in checks],
        }
        self._append(KIND_DECIDED, call_id, payload)

    def call_finished(self, *, call_id: str, status: str, error: str | None) -> None:
        self._append(KIND_FINISHED, call_id, {"status": status, "error": error})

    def events(self) -> list[AuditEvent]:
        """Every event, oldest first."""
        try:
            return [
                AuditEvent(seq, recorded_at, kind, call_id, json.loads(payload))
                for seq, recorded_at, kind, call_id, payload, _, _ in self._rows()
            ]
        except ValueError as exc:
            raise AuditError("the audit log holds an unreadable event") from exc

    def unfinished_calls(self) -> list[str]:
        """Ids of calls that were allowed but have no recorded ending.

        The tool may be running now, or the process stopped before it could
        record the result, so the tool may or may not have had an effect.
        """
        events = self.events()
        finished = {event.call_id for event in events if event.kind == KIND_FINISHED}
        return [
            event.call_id
            for event in events
            if event.kind == KIND_DECIDED
            and event.payload.get("allowed")
            and event.call_id not in finished
        ]

    def verify(self, *, known_head: str | None = None) -> ChainCheck:
        """Check the hash chain.

        Pass a ``head`` you saved earlier as ``known_head`` to also detect a log
        that was cut short or rebuilt since then.
        """
        previous = GENESIS_HASH
        seen_known_head = known_head in (None, GENESIS_HASH)
        count = 0
        for row in self._rows():
            *content, stored_hash = row
            position = count + 1
            if row[0] != position or row[5] != previous or stored_hash != _hash_event(*content):
                return ChainCheck(ok=False, events=count, head=previous, broken_at=position)
            count = position
            previous = stored_hash
            seen_known_head = seen_known_head or stored_hash == known_head
        return ChainCheck(ok=seen_known_head, events=count, head=previous)

    def _prepare(self) -> None:
        with self._transaction() as connection:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version == SCHEMA_VERSION:
                return
            tables = connection.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
            if version != 0 or tables:
                raise AuditError("the file is not an audit log this version can use")
            for statement in _SCHEMA:
                connection.execute(statement)

    def _append(self, kind: str, call_id: str, payload: dict[str, Any]) -> None:
        text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        with self._transaction() as connection:
            last = connection.execute(
                "SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq, previous = (last[0] + 1, last[1]) if last else (1, GENESIS_HASH)
            content = (seq, datetime.now(UTC).isoformat(), kind, call_id, text, previous)
            connection.execute(
                f"INSERT INTO events ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
                (*content, _hash_event(*content)),
            )

    def _rows(self) -> list[tuple[Any, ...]]:
        try:
            with self._lock:
                return self._connection.execute(
                    f"SELECT {_COLUMNS} FROM events ORDER BY seq"  # noqa: S608
                ).fetchall()
        except sqlite3.Error as exc:
            raise AuditError(f"could not read the audit log: {exc}") from exc

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """Hold the write lock, so no other process can add an event in between."""
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                try:
                    yield self._connection
                    self._connection.execute("COMMIT")
                except BaseException:
                    if self._connection.in_transaction:
                        self._connection.execute("ROLLBACK")
                    raise
            except sqlite3.Error as exc:
                raise AuditError(f"could not write to the audit log: {exc}") from exc


def _hash_event(*content: Any) -> str:
    # JSON keeps the fields apart, so moving text between them changes the hash.
    # SQLite can return bytes from an edited file. ``repr`` keeps those from
    # crashing the check, and they can never match a hash made from text.
    return hashlib.sha256(
        json.dumps(content, separators=(",", ":"), default=repr).encode()
    ).hexdigest()


def _describe_check(check: AccessCheck) -> dict[str, Any]:
    decision = check.decision
    return {
        "action": check.action,
        "resource_type": check.resource_type,
        "resource_id": check.resource_id,
        "allow": decision.allow,
        "error": decision.error,
        "reasons": list(decision.reasons),
        "matched_grants": list(decision.matched_grants),
        "decision_id": decision.decision_id,
        "evaluator": decision.evaluator,
        "policy_version": decision.policy_version,
        "policy_digest": decision.policy_digest,
    }
