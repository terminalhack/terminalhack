"""SQLite-based session/log index.

The on-disk layout is a directory hierarchy of raw text logs, plus one
SQLite database that indexes:

* one row per session (sessions table),
* one row per (session, device) (devices table),
* one row per command execution (commands table),
* one row per session-level event for replay (events table - written by the
  replay sink, optional).

We deliberately keep the schema small and append-only so that the index
can be rebuilt from raw logs in disaster recovery.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from terminalhack.errors import StorageError
from terminalhack.utils.paths import index_db_path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id            TEXT    PRIMARY KEY,
    label         TEXT    NOT NULL DEFAULT '',
    started_at    TEXT    NOT NULL,
    ended_at      TEXT,
    success_count INTEGER NOT NULL DEFAULT 0,
    failed_count  INTEGER NOT NULL DEFAULT 0,
    duration_sec  REAL    NOT NULL DEFAULT 0,
    devices_json  TEXT    NOT NULL DEFAULT '[]',
    commands_json TEXT    NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS devices (
    session_id   TEXT NOT NULL,
    device       TEXT NOT NULL,
    success      INTEGER,            -- 0/1, NULL while in flight
    error        TEXT,
    log_path     TEXT NOT NULL,
    PRIMARY KEY (session_id, device),
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS commands (
    session_id    TEXT    NOT NULL,
    device        TEXT    NOT NULL,
    seq           INTEGER NOT NULL,
    command       TEXT    NOT NULL,
    started_at    TEXT    NOT NULL,
    ended_at      TEXT,
    duration_sec  REAL,
    truncated     INTEGER NOT NULL DEFAULT 0,
    error         TEXT,
    PRIMARY KEY (session_id, device, seq),
    FOREIGN KEY (session_id, device) REFERENCES devices(session_id, device) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_started_at ON sessions(started_at);
CREATE INDEX IF NOT EXISTS idx_devices_session     ON devices(session_id);
CREATE INDEX IF NOT EXISTS idx_commands_session    ON commands(session_id);
"""


class SessionIndex:
    """Thread-safe SQLite wrapper for the session index."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or index_db_path()
        # check_same_thread=False because we wrap access in our own RLock so
        # the storage layer can be used from worker threads (CLI Rich console)
        # in addition to the asyncio event loop.
        self._conn = sqlite3.connect(
            self._path,
            check_same_thread=False,
            isolation_level=None,  # autocommit; we manage txs explicitly
            timeout=30.0,
        )
        self._lock = threading.RLock()
        self._configure()
        self._init_schema()

    # Connection / schema ------------------------------------------------------

    def _configure(self) -> None:
        try:
            with self._lock:
                self._conn.execute("PRAGMA foreign_keys = ON")
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._conn.execute("PRAGMA synchronous = NORMAL")
        except sqlite3.Error as exc:
            raise StorageError(f"failed to configure index db: {exc}") from exc

    def _init_schema(self) -> None:
        try:
            with self._lock:
                self._conn.executescript(_SCHEMA)
        except sqlite3.Error as exc:
            raise StorageError(f"failed to initialize index db schema: {exc}") from exc

    @contextmanager
    def _txn(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                yield self._conn
                self._conn.execute("COMMIT")
            except Exception:
                with suppress(sqlite3.Error):
                    self._conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock, suppress(sqlite3.Error):
            self._conn.close()

    # Writers ------------------------------------------------------------------

    def insert_session(
        self,
        *,
        session_id: str,
        label: str,
        devices: list[str],
        commands: list[str],
        started_at: datetime | None = None,
    ) -> None:
        ts = (started_at or _utcnow()).isoformat()
        try:
            with self._txn() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO sessions
                        (id, label, started_at, devices_json, commands_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (session_id, label, ts, json.dumps(devices), json.dumps(commands)),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"insert_session failed: {exc}") from exc

    def finalize_session(
        self,
        *,
        session_id: str,
        success_count: int,
        failed_count: int,
        duration_sec: float,
        ended_at: datetime | None = None,
    ) -> None:
        ts = (ended_at or _utcnow()).isoformat()
        try:
            with self._txn() as conn:
                conn.execute(
                    """
                    UPDATE sessions
                       SET ended_at = ?, success_count = ?, failed_count = ?, duration_sec = ?
                     WHERE id = ?
                    """,
                    (ts, success_count, failed_count, duration_sec, session_id),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"finalize_session failed: {exc}") from exc

    def upsert_device(
        self,
        *,
        session_id: str,
        device: str,
        log_path: Path,
        success: bool | None = None,
        error: str | None = None,
    ) -> None:
        try:
            with self._txn() as conn:
                conn.execute(
                    """
                    INSERT INTO devices (session_id, device, log_path, success, error)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(session_id, device) DO UPDATE SET
                        log_path = excluded.log_path,
                        success  = excluded.success,
                        error    = excluded.error
                    """,
                    (session_id, device, str(log_path), _bool_to_int(success), error),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"upsert_device failed: {exc}") from exc

    def insert_command_start(
        self,
        *,
        session_id: str,
        device: str,
        seq: int,
        command: str,
        started_at: datetime | None = None,
    ) -> None:
        ts = (started_at or _utcnow()).isoformat()
        try:
            with self._txn() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO commands
                        (session_id, device, seq, command, started_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (session_id, device, seq, command, ts),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"insert_command_start failed: {exc}") from exc

    def update_command_end(
        self,
        *,
        session_id: str,
        device: str,
        seq: int,
        duration_sec: float,
        truncated: bool,
        error: str | None,
        ended_at: datetime | None = None,
    ) -> None:
        ts = (ended_at or _utcnow()).isoformat()
        try:
            with self._txn() as conn:
                conn.execute(
                    """
                    UPDATE commands
                       SET ended_at = ?, duration_sec = ?, truncated = ?, error = ?
                     WHERE session_id = ? AND device = ? AND seq = ?
                    """,
                    (ts, duration_sec, 1 if truncated else 0, error, session_id, device, seq),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"update_command_end failed: {exc}") from exc

    # Readers ------------------------------------------------------------------

    def list_sessions(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(
                """
                SELECT id, label, started_at, ended_at,
                       success_count, failed_count, duration_sec, devices_json
                  FROM sessions
                 ORDER BY started_at DESC
                 LIMIT ?
                """,
                (limit,),
            )
            rows = cur.fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "id": r[0],
                    "label": r[1],
                    "started_at": r[2],
                    "ended_at": r[3],
                    "success_count": r[4],
                    "failed_count": r[5],
                    "duration_sec": r[6],
                    "devices": json.loads(r[7]) if r[7] else [],
                }
            )
        return out

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute(
                "SELECT id, label, started_at, ended_at, success_count, failed_count, "
                "duration_sec, devices_json, commands_json FROM sessions WHERE id = ?",
                (session_id,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return {
            "id": row[0],
            "label": row[1],
            "started_at": row[2],
            "ended_at": row[3],
            "success_count": row[4],
            "failed_count": row[5],
            "duration_sec": row[6],
            "devices": json.loads(row[7]) if row[7] else [],
            "commands": json.loads(row[8]) if row[8] else [],
        }

    def list_devices(self, session_id: str) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT device, success, error, log_path FROM devices WHERE session_id = ? "
                "ORDER BY device",
                (session_id,),
            )
            rows = cur.fetchall()
        return [
            {"device": r[0], "success": _int_to_bool(r[1]), "error": r[2], "log_path": r[3]}
            for r in rows
        ]

    def delete_session(self, session_id: str) -> None:
        with self._lock, self._txn() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE id = ?",
                (session_id,),
            )


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _bool_to_int(v: bool | None) -> int | None:
    if v is None:
        return None
    return 1 if v else 0


def _int_to_bool(v: int | None) -> bool | None:
    if v is None:
        return None
    return bool(v)
