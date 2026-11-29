"""SQLite WAL StateStore: the authoritative, crash-safe state of sessions, approvals and
dispatched tool executions (SPEC-v0.2 §4, §6; ADR-006).

`drongo wrap` and the approval / state CLIs are separate processes that share this one
database: every state advance is a conditional update (CAS) inside a `BEGIN IMMEDIATE`
transaction, so concurrent writers serialize instead of racing. The store stays inside
the `state` domain of `storage`: it never imports `audit`, and the audit stream never
imports it.

Fail-closed: a database that is not a valid SQLite file, fails `quick_check`, carries an
unsupported schema version or misses expected tables or columns is refused -- never
overwritten, rebuilt or replaced by the in-memory store. All files live under
`DRONGO_STATE_DIR` (0700): the database and its `-wal` / `-shm` sidecars are created
under `umask 0077` and enforced to 0600 on every open.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from collections.abc import Mapping
from typing import Any, Iterator, Sequence

from drongo.storage.redact import redact
from drongo.storage.state import (
    CLOSED_STATE,
    READY_STATE,
    VERIFICATION_OUTCOMES,
    ApprovalLedger,
    SessionRecord,
    StateStore,
    StateTransition,
    VerificationRecord,
    _utc_now,
)

STATE_DB_FILENAME = "state.db"
SUPPORTED_SCHEMA_VERSION = 3
REPLAY_MAX_EVENTS = 1024
REPLAY_MAX_BYTES = 16 * 1024 * 1024
REPLAY_MAX_EVENT_BYTES = 256 * 1024
REPLAY_TTL_SECONDS = 300
#: Terminal execution records younger than this are kept (SPEC-v0.2 §6.5).
EXECUTION_RETENTION_DAYS = 7
BUSY_TIMEOUT_MS = 5000
HEARTBEAT_INTERVAL_S = 5.0
#: Concurrent first starts race for the initial WAL switch; a few short retries settle it.
_OPEN_ATTEMPTS = 10
_OPEN_RETRY_DELAY_S = 0.05

FSM_STATES = ("STARTING", "VERIFYING_INITIAL", "READY", "REVERIFYING", "DRIFT_LOCKED", "CLOSED")
APPROVAL_STATUSES = ("PENDING", "APPROVED", "DENIED", "EXPIRED", "CANCELLED", "CONSUMED")
EXECUTION_STATES = ("PREPARED", "DISPATCHED", "COMPLETED", "FAILED", "UNKNOWN", "RESOLVED")
#: Decisions a PENDING approval can be CAS-ed into.
PENDING_DECISIONS = ("APPROVED", "DENIED", "EXPIRED", "CANCELLED")
#: Terminal execution records that housekeeping may delete.
TERMINAL_EXECUTION_STATES = ("COMPLETED", "FAILED", "RESOLVED")

_MIGRATION_V1 = (
    """
    CREATE TABLE sessions (
        session_id      TEXT PRIMARY KEY,
        server_name     TEXT NOT NULL,
        workspace_path  TEXT NOT NULL,
        profile_name    TEXT NOT NULL,
        fsm_state       TEXT NOT NULL CHECK (fsm_state IN
                            ('STARTING', 'VERIFYING_INITIAL', 'READY', 'REVERIFYING', 'DRIFT_LOCKED', 'CLOSED')),
        drift_reason    TEXT,
        pid             INTEGER NOT NULL,
        started_at      TEXT NOT NULL,
        heartbeat_at    TEXT NOT NULL,
        closed_at       TEXT
    )
    """,
    """
    CREATE TABLE approvals (
        approval_id           TEXT PRIMARY KEY,
        session_id            TEXT NOT NULL REFERENCES sessions(session_id),
        server_name           TEXT NOT NULL,
        tool_name             TEXT NOT NULL,
        l3_tool_hash          TEXT NOT NULL,
        args_jcs_sha256       TEXT NOT NULL,
        args_preview_redacted TEXT NOT NULL,
        status                TEXT NOT NULL CHECK (status IN
                            ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED', 'CONSUMED')),
        created_at            TEXT NOT NULL,
        expires_at            TEXT NOT NULL,
        decided_at            TEXT,
        decided_by            TEXT,
        decision_reason       TEXT
    )
    """,
    "CREATE INDEX idx_approvals_pending ON approvals(status, expires_at)",
    """
    CREATE TABLE tool_executions (
        exec_id         TEXT PRIMARY KEY,
        session_id      TEXT NOT NULL REFERENCES sessions(session_id),
        approval_id     TEXT REFERENCES approvals(approval_id),
        server_name     TEXT NOT NULL,
        tool_name       TEXT NOT NULL,
        args_jcs_sha256 TEXT NOT NULL,
        state           TEXT NOT NULL CHECK (state IN
                            ('PREPARED', 'DISPATCHED', 'COMPLETED', 'FAILED', 'UNKNOWN', 'RESOLVED')),
        dispatched_at   TEXT,
        finished_at     TEXT,
        error_code      INTEGER,
        resolution_note TEXT
    )
    """,
    "CREATE INDEX idx_exec_unknown ON tool_executions(server_name, tool_name, args_jcs_sha256, state)",
)

_MIGRATION_V2 = (
    """
    CREATE TABLE lease_candidates (
        approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id),
        path_prefix_hash TEXT
    )
    """,
    """
    CREATE TABLE approval_leases (
        lease_id TEXT PRIMARY KEY,
        approval_id TEXT NOT NULL UNIQUE REFERENCES approvals(approval_id),
        session_id TEXT REFERENCES sessions(session_id),
        workspace_path TEXT NOT NULL,
        server_name TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        l3_tool_hash TEXT NOT NULL,
        scope TEXT NOT NULL CHECK (scope IN ('tool', 'path_prefix')),
        path_prefix_hash TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT,
        revoked_at TEXT,
        CHECK ((session_id IS NULL) = (expires_at IS NOT NULL)),
        CHECK ((path_prefix_hash IS NOT NULL) = (scope = 'path_prefix'))
    )
    """,
    "CREATE INDEX idx_leases_binding ON approval_leases(server_name, tool_name, l3_tool_hash, workspace_path)",
    "ALTER TABLE tool_executions ADD COLUMN lease_id TEXT REFERENCES approval_leases(lease_id)",
    """
    CREATE TRIGGER clear_decided_lease_candidate AFTER UPDATE OF status ON approvals
    WHEN NEW.status <> 'PENDING'
    BEGIN
        DELETE FROM lease_candidates WHERE approval_id = NEW.approval_id;
    END
    """,
)

_MIGRATION_V3 = (
    """CREATE TABLE sse_replay (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        stream_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload BLOB NOT NULL,
        created_at REAL NOT NULL
    )""",
    "CREATE INDEX idx_replay_stream ON sse_replay(session_id, stream_id, event_id)",
    "CREATE INDEX idx_replay_expiry ON sse_replay(created_at)",
)

_V1_COLUMNS: dict[str, frozenset[str]] = {
    "sessions": frozenset(
        {"session_id", "server_name", "workspace_path", "profile_name", "fsm_state",
         "drift_reason", "pid", "started_at", "heartbeat_at", "closed_at"}
    ),
    "approvals": frozenset(
        {"approval_id", "session_id", "server_name", "tool_name", "l3_tool_hash",
         "args_jcs_sha256", "args_preview_redacted", "status", "created_at", "expires_at",
         "decided_at", "decided_by", "decision_reason"}
    ),
    "tool_executions": frozenset(
        {"exec_id", "session_id", "approval_id", "server_name", "tool_name", "args_jcs_sha256",
         "state", "dispatched_at", "finished_at", "error_code", "resolution_note"}
    ),
}
_V2_COLUMNS = {
    **_V1_COLUMNS,
    "tool_executions": _V1_COLUMNS["tool_executions"] | {"lease_id"},
    "lease_candidates": frozenset({"approval_id", "path_prefix_hash"}),
    "approval_leases": frozenset({
        "lease_id", "approval_id", "session_id", "workspace_path", "server_name",
        "tool_name", "l3_tool_hash", "scope", "path_prefix_hash", "created_at",
        "expires_at", "revoked_at",
    }),
}
_EXPECTED_COLUMNS = {
    **_V2_COLUMNS,
    "sse_replay": frozenset({"event_id", "session_id", "stream_id", "event_type", "payload", "created_at"}),
}
_CONTROL_COLUMNS = frozenset({"singleton", "frozen"})
_OUR_TABLES = frozenset(_EXPECTED_COLUMNS) | {"emergency_control"}


class ReplayCursorError(Exception):
    """An SSE cursor cannot be resumed in this session."""


class StateStoreError(Exception):
    """The authoritative state store cannot be used; the caller must fail closed.

    Raised for a corrupt or unsupported database and for a database that cannot be
    written (lock timeout, full disk). Never raised for a CAS that simply did not match.
    """


class EmergencyFrozenError(StateStoreError):
    """The persisted emergency gate refused dispatch."""


class ApprovalRaceLostError(StateStoreError):
    """The pre-dispatch transaction lost the `APPROVED -> CONSUMED` race: the approval
    was decided (or voided) by someone else between the runtime's recheck and the
    dispatch, so the call must not be forwarded."""


class SyncUsageError(StateStoreError):
    """A store method was called with an argument combination it cannot serve."""


_TARGET_SUFFIX_GLOB = "[0-9a-f]" * 64
_TARGET_GLOBS = tuple(f"{kind}:{_TARGET_SUFFIX_GLOB}" for kind in ("resource", "prompt"))


def target_ledger_kind(name: str) -> str | None:
    kind, sep, digest = name.partition(":")
    if sep and kind in {"resource", "prompt"} and len(digest) == 64 and not set(digest) - set("0123456789abcdef"):
        return kind
    return None


def _pid_alive(pid: int) -> bool:
    """True when a process with `pid` exists.

    `ProcessLookupError` means it is gone; `PermissionError` means it exists but belongs
    to another user, which still counts as alive (never sweep on an unclear answer).
    """
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _format_timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


class SQLiteWALStateStore(StateStore, ApprovalLedger):
    """The `state.db` backend of the `StateStore` contract plus the approval CAS lifecycle
    (the `ApprovalLedger` capability) that M09 and M10 build on."""

    def __init__(self, state_dir: Path, *, workspace_path: str | None = None, pid: int | None = None) -> None:
        self.state_dir = state_dir
        self.db_path = state_dir / STATE_DB_FILENAME
        self._workspace_path = workspace_path or os.path.realpath(os.getcwd())
        self._pid = os.getpid() if pid is None else pid
        self._conn: sqlite3.Connection | None = None
        self._open()

    # -- open, migrate, verify ---------------------------------------------------

    def _open(self) -> None:
        """Connect under a private umask, enforce file modes, migrate and verify.

        Everything runs before any other statement; any failure raises StateStoreError
        and leaves the database file byte-for-byte as it was. Two processes starting at
        the same moment serialize: switching a fresh database into WAL mode can fail with
        an immediate "database is locked" while the other start is mid-migration (the
        busy timeout does not apply to that lock), so lock errors are retried briefly
        before the store refuses. Corruption and schema problems are never retried.
        """
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        previous_umask = os.umask(0o077)
        try:
            for attempt in range(_OPEN_ATTEMPTS):
                try:
                    self._connect_and_prepare()
                    break
                except sqlite3.OperationalError as exc:
                    self._close_quietly()
                    if "locked" not in str(exc).lower() or attempt + 1 == _OPEN_ATTEMPTS:
                        raise StateStoreError(
                            f"'{self.db_path}' is not a usable state database: {exc}"
                        ) from exc
                    time.sleep(_OPEN_RETRY_DELAY_S)
                except sqlite3.Error as exc:
                    self._close_quietly()
                    raise StateStoreError(f"'{self.db_path}' is not a usable state database: {exc}") from exc
                except StateStoreError:
                    self._close_quietly()
                    raise
        finally:
            os.umask(previous_umask)
        self._enforce_file_modes()

    def _connect_and_prepare(self) -> None:
        self._conn = sqlite3.connect(str(self.db_path), isolation_level=None)
        mode = self._conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        if mode != "wal":
            raise StateStoreError(
                f"'{self.db_path}' cannot run in WAL mode (journal_mode={mode!r}); "
                "refusing to work with a weaker journal."
            )
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA journal_size_limit=4194304")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
        self._verify_integrity()
        self._preflight_tables()
        self._migrate()
        with self._immediate() as conn:
            self._verify_schema()
            if conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'emergency_control'"
            ).fetchone() is None:
                conn.execute(
                    "CREATE TABLE emergency_control ("
                    "singleton INTEGER PRIMARY KEY CHECK (singleton = 1), "
                    "frozen INTEGER NOT NULL CHECK (frozen IN (0, 1)))"
                )
                conn.execute("INSERT INTO emergency_control VALUES (1, 0)")
            self._frozen(conn)

    def _verify_integrity(self) -> None:
        result = self._conn.execute("PRAGMA quick_check").fetchone()
        if result is None or result[0] != "ok":
            raise StateStoreError(
                f"'{self.db_path}' is corrupt (quick_check: {result[0] if result else 'no result'}); "
                "refusing to touch it."
            )

    def _migrate(self) -> None:
        """Create the bookkeeping table, then apply pending migrations, each in its own
        transaction with the version re-read inside it, so concurrent first starts
        serialize instead of replaying each other."""
        assert self._conn is not None
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        for version, statements in ((1, _MIGRATION_V1), (2, _MIGRATION_V2), (3, _MIGRATION_V3)):
            with self._immediate():
                current = self._conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
                if current is not None and current > SUPPORTED_SCHEMA_VERSION:
                    raise StateStoreError(
                        f"'{self.db_path}' was written by a newer Drongo "
                        f"(schema version {current} > {SUPPORTED_SCHEMA_VERSION}); refusing to open it."
                    )
                if current is not None and current >= version:
                    continue
                if current is not None:
                    self._verify_schema(schema_version=current)
                for statement in statements:
                    self._conn.execute(statement)
                self._conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (version, _utc_now()),
                )

    def _preflight_tables(self) -> None:
        """Before any migration touches the file: a database that holds Drongo tables
        without their migration record, or tables that are not Drongo's at all, is not
        ours to repair."""
        assert self._conn is not None
        tables = {row[0] for row in self._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        stranger = tables - {"schema_migrations", "sqlite_sequence"} - _OUR_TABLES
        if stranger:
            raise StateStoreError(
                f"'{self.db_path}' holds tables that are not Drongo's ({sorted(stranger)}); "
                "refusing to touch it."
            )
        if "schema_migrations" not in tables and (tables & _OUR_TABLES):
            raise StateStoreError(
                f"'{self.db_path}' has Drongo tables but no schema_migrations record; refusing to touch it."
            )

    def _verify_schema(self, *, schema_version: int = SUPPORTED_SCHEMA_VERSION) -> None:
        """The recorded version must match the expected tables and columns exactly; anything
        else is a tampered or partially written database."""
        assert self._conn is not None
        tables = {row[0] for row in self._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        versions = [row[0] for row in self._conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
        if versions and versions[-1] > SUPPORTED_SCHEMA_VERSION:
            raise StateStoreError(
                f"'{self.db_path}' was written by a newer Drongo "
                f"(schema version {max(versions)} > {SUPPORTED_SCHEMA_VERSION}); refusing to open it."
            )
        if versions != list(range(1, schema_version + 1)):
            raise StateStoreError(f"'{self.db_path}' has an invalid schema migration history.")
        expected_columns = {1: _V1_COLUMNS, 2: _V2_COLUMNS, 3: _EXPECTED_COLUMNS}[schema_version]
        if schema_version == 3 and "emergency_control" in tables:
            expected_columns = {**expected_columns, "emergency_control": _CONTROL_COLUMNS}
        unexpected = (tables & _OUR_TABLES) - expected_columns.keys()
        if unexpected:
            raise StateStoreError("State database has unexpected tables for its schema version.")
        missing = expected_columns.keys() - tables
        if missing:
            raise StateStoreError(
                f"'{self.db_path}' claims schema version {max(versions)} but misses {sorted(missing)}; "
                "refusing to touch it."
            )
        for table, expected in expected_columns.items():
            present = {row[1] for row in self._conn.execute(f"PRAGMA table_info({table})")}
            if present != expected:
                raise StateStoreError(
                    f"'{self.db_path}': columns of '{table}' do not match schema version "
                    f"{max(versions)} (missing {sorted(expected - present)}, unexpected {sorted(present - expected)}); "
                    "refusing to touch it."
                )

    def _enforce_file_modes(self) -> None:
        os.chmod(self.state_dir, 0o700)
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(f"{self.db_path}{suffix}")
            if candidate.exists():
                os.chmod(candidate, 0o600)

    @contextmanager
    def _immediate(self) -> Iterator[sqlite3.Connection]:
        """One `BEGIN IMMEDIATE` transaction: commits, or rolls everything back."""
        conn = self._require_conn()
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass  # the connection is already unusable; the caller sees the real error
            raise
        else:
            conn.execute("COMMIT")

    @contextmanager
    def _translated(self) -> Iterator[None]:
        """Turn SQLite failures into StateStoreError; CAS misses stay `False` returns."""
        try:
            yield
        except sqlite3.Error as exc:
            raise StateStoreError(f"state database operation failed: {exc}") from exc

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise StateStoreError("The state store is closed.")
        return self._conn

    @staticmethod
    def _prune_replay(conn: sqlite3.Connection, now: float) -> None:
        conn.execute("DELETE FROM sse_replay WHERE created_at <= ?", (now - REPLAY_TTL_SECONDS,))
        conn.execute(
            "DELETE FROM sse_replay WHERE event_id <= (SELECT event_id FROM sse_replay "
            "ORDER BY event_id DESC LIMIT 1 OFFSET ?)", (REPLAY_MAX_EVENTS,)
        )
        conn.execute(
            "DELETE FROM sse_replay WHERE event_id IN (SELECT event_id FROM "
            "(SELECT event_id, SUM(length(payload)) OVER (ORDER BY event_id DESC) AS bytes "
            "FROM sse_replay) WHERE bytes > ?)", (REPLAY_MAX_BYTES,)
        )

    def prune_replay(self) -> None:
        with self._translated(), self._immediate() as conn:
            self._prune_replay(conn, time.time())

    def add_replay_event(self, session_id: str, stream_id: str, event_type: str,
                         payload: Mapping[str, Any]) -> tuple[int, bytes]:
        data = json.dumps(redact(payload, scrub_keys=True), ensure_ascii=True, allow_nan=False).encode()
        if len(data) > REPLAY_MAX_EVENT_BYTES:
            raise StateStoreError("SSE replay event exceeds its persistence size limit.")
        with self._translated(), self._immediate() as conn:
            now = time.time()
            inserted = conn.execute(
                "INSERT INTO sse_replay(session_id, stream_id, event_type, payload, created_at) VALUES (?, ?, ?, ?, ?)",
                (session_id, stream_id, event_type, data, now),
            )
            self._prune_replay(conn, now)
            return inserted.lastrowid, data

    def read_replay(self, session_id: str, event_id: int) -> tuple[str, list[tuple[int, bytes]]]:
        with self._translated(), self._immediate() as conn:
            self._prune_replay(conn, time.time())
            cursor = conn.execute(
                "SELECT stream_id FROM sse_replay WHERE session_id = ? AND event_id = ?",
                (session_id, event_id),
            ).fetchone()
            if cursor is not None:
                stream_id = cursor[0]
                rows = conn.execute(
                    "SELECT event_id, payload FROM sse_replay WHERE session_id = ? AND stream_id = ? AND event_type = 'message' "
                    "AND event_id > ? ORDER BY event_id", (session_id, stream_id, event_id),
                ).fetchall()
                return stream_id, rows
        raise ReplayCursorError("SSE replay cursor is unavailable.")

    def delete_replay(self, session_id: str) -> None:
        with self._translated(), self._immediate() as conn:
            conn.execute("DELETE FROM sse_replay WHERE session_id = ?", (session_id,))

    def is_completed_cursor(self, session_id: str, event_id: int) -> bool:
        with self._translated():
            return self._require_conn().execute(
                "SELECT 1 FROM sse_replay WHERE session_id = ? AND event_id = ? AND event_type = 'message'",
                (session_id, event_id),
            ).fetchone() is not None

    def close(self) -> None:
        """Close the connection; SQLite then checkpoints and removes -wal / -shm."""
        self._close_quietly()

    def _close_quietly(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            self._conn = None

    # -- sessions (the StateStore contract) --------------------------------------

    def open_session(self, server: str, *, profile: str, mode: str) -> SessionRecord:
        with self._translated():
            record = SessionRecord(
                session_id=uuid.uuid4().hex,
                server=server,
                profile=profile,
                mode=mode,
                opened_at=_utc_now(),
            )
            with self._immediate() as conn:
                conn.execute(
                    "INSERT INTO sessions (session_id, server_name, workspace_path, profile_name, "
                    "fsm_state, drift_reason, pid, started_at, heartbeat_at, closed_at) "
                    "VALUES (?, ?, ?, ?, 'STARTING', NULL, ?, ?, ?, NULL)",
                    (
                        record.session_id,
                        server,
                        self._workspace_path,
                        profile,
                        self._pid,
                        record.opened_at,
                        record.opened_at,
                    ),
                )
            return record

    def record_transition(
        self,
        session_id: str,
        transition: StateTransition,
        *,
        integrity_verified: bool,
    ) -> None:
        """Persist one FSM transition. `drift_reason` is only written when the session
        locks (and is preserved on the way out); a CLOSED transition stamps `closed_at`.
        Every transition also refreshes the heartbeat."""
        closed_at = _utc_now() if transition.to_state == CLOSED_STATE else None
        with self._translated():
            with self._immediate() as conn:
                cursor = conn.execute(
                    "UPDATE sessions SET fsm_state = ?, "
                    "drift_reason = CASE WHEN ? = 'DRIFT_LOCKED' THEN ? ELSE drift_reason END, "
                    "heartbeat_at = ?, closed_at = COALESCE(?, closed_at) "
                    "WHERE session_id = ? AND closed_at IS NULL",
                    (
                        transition.to_state,
                        transition.to_state,
                        transition.reason,
                        _utc_now(),
                        closed_at,
                        session_id,
                    ),
                )
                if cursor.rowcount and transition.to_state in {"REVERIFYING", "DRIFT_LOCKED"}:
                    server_name = conn.execute(
                        "SELECT server_name FROM sessions WHERE session_id = ?", (session_id,),
                    ).fetchone()[0]
                    self._invalidate_server_leases(conn, server_name)
                if cursor.rowcount and transition.to_state == CLOSED_STATE:
                    self._mark_targets_unknown(conn, session_id)
        if cursor.rowcount == 0:
            raise KeyError(f"Unknown or already closed session id '{session_id}'.")

    def record_verification(self, session_id: str, verification: VerificationRecord) -> None:
        """A verification outcome is audited elsewhere; here it only refreshes the heartbeat."""
        if verification.outcome not in VERIFICATION_OUTCOMES:
            raise ValueError(f"Unknown verification outcome '{verification.outcome}'.")
        if not self._touch_heartbeat_row(session_id):
            raise KeyError(f"Unknown or already closed session id '{session_id}'.")

    def get_session(self, session_id: str) -> SessionRecord | None:
        with self._translated():
            row = self._require_conn().execute(
                "SELECT session_id, server_name, profile_name, fsm_state, drift_reason, "
                "started_at, closed_at FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        return SessionRecord(
            session_id=row[0],
            server=row[1],
            profile=row[2],
            mode="",  # the launch mode lives in the audit stream, not in state.db
            opened_at=row[5],
            state=row[3],
            integrity_verified=row[3] == READY_STATE,
            drift_reason=row[4],
        )

    def latest_session(self, server: str) -> SessionRecord | None:
        with self._translated():
            row = self._require_conn().execute(
                "SELECT session_id FROM sessions WHERE server_name = ? "
                "ORDER BY started_at DESC, rowid DESC LIMIT 1",
                (server,),
            ).fetchone()
        return None if row is None else self.get_session(row[0])

    # -- sessions (maintenance) ----------------------------------------------------

    def _touch_heartbeat_row(self, session_id: str) -> bool:
        with self._translated():
            with self._immediate() as conn:
                cursor = conn.execute(
                    "UPDATE sessions SET heartbeat_at = ? WHERE session_id = ? AND closed_at IS NULL",
                    (_utc_now(), session_id),
                )
        return cursor.rowcount > 0

    def touch_heartbeat(self, session_id: str) -> bool:
        """Refresh `heartbeat_at` while the session is still open; False once it is closed."""
        return self._touch_heartbeat_row(session_id)

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._translated():
            rows = self._require_conn().execute(
                "SELECT session_id, server_name, workspace_path, profile_name, fsm_state, "
                "drift_reason, pid, started_at, heartbeat_at, closed_at "
                "FROM sessions ORDER BY started_at, rowid"
            ).fetchall()
        names = ("session_id", "server_name", "workspace_path", "profile_name", "fsm_state",
                 "drift_reason", "pid", "started_at", "heartbeat_at", "closed_at")
        return [dict(zip(names, row)) for row in rows]

    # -- approvals ------------------------------------------------------------------

    def record_approval(
        self,
        approval_id: str,
        *,
        session_id: str,
        server_name: str,
        tool_name: str,
        l3_tool_hash: str,
        args_jcs_sha256: str,
        args_preview_redacted: str,
        created_at: str,
        expires_at: str,
        exec_id: str | None = None,
        lease_eligible: bool = False,
        path_prefix_hash: str | None = None,
    ) -> None:
        """Insert a PENDING approval; with `exec_id`, the ledger's PREPARED record is
        created in the same transaction, as SPEC-v0.2 §6.1 requires."""
        with self._translated():
            with self._immediate() as conn:
                if self._frozen(conn):
                    raise EmergencyFrozenError("Drongo is frozen.")
                conn.execute(
                    "INSERT INTO approvals (approval_id, session_id, server_name, tool_name, "
                    "l3_tool_hash, args_jcs_sha256, args_preview_redacted, status, created_at, "
                    "expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)",
                    (
                        approval_id, session_id, server_name, tool_name, l3_tool_hash,
                        args_jcs_sha256, args_preview_redacted, created_at, expires_at,
                    ),
                )
                if exec_id is not None:
                    conn.execute(
                        "INSERT INTO tool_executions (exec_id, session_id, approval_id, "
                        "server_name, tool_name, args_jcs_sha256, state) "
                        "VALUES (?, ?, ?, ?, ?, ?, 'PREPARED')",
                        (exec_id, session_id, approval_id, server_name, tool_name, args_jcs_sha256),
                    )
                if lease_eligible:
                    conn.execute(
                        "INSERT INTO lease_candidates (approval_id, path_prefix_hash) VALUES (?, ?)",
                        (approval_id, path_prefix_hash),
                    )

    def decide_approval(
        self,
        approval_id: str,
        *,
        status: str,
        decided_by: str,
        decision_reason: str | None = None,
        decided_at: str | None = None,
    ) -> bool:
        """CAS `PENDING -> status`; False when the approval is gone or no longer pending."""
        if status not in PENDING_DECISIONS:
            raise ValueError(f"A pending approval cannot be decided into '{status}'.")
        moment = decided_at or _utc_now()
        with self._translated():
            with self._immediate() as conn:
                cursor = conn.execute(
                    "UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?, "
                    "decision_reason = ? WHERE approval_id = ? AND status = 'PENDING'",
                    (status, moment, decided_by, decision_reason, approval_id),
                )
        return cursor.rowcount > 0

    def consume_approval(self, approval_id: str, *, consumed_at: str | None = None) -> bool:
        """CAS `APPROVED -> CONSUMED`; False when it was never approved or already consumed."""
        moment = consumed_at or _utc_now()
        with self._translated():
            with self._immediate() as conn:
                cursor = conn.execute(
                    "UPDATE approvals SET status = 'CONSUMED', decided_at = ?, "
                    "decided_by = 'runtime', decision_reason = 'dispatched' "
                    "WHERE approval_id = ? AND status = 'APPROVED'",
                    (moment, approval_id),
                )
        return cursor.rowcount > 0

    def grant_lease(
        self, approval_id: str, *, duration_ms: int | None, scope: str,
        decision_reason: str | None = None,
    ) -> str | None:
        """Approve one pending call and grant its lease in the same transaction."""
        if scope not in {"tool", "path_prefix"}:
            raise SyncUsageError("Unknown lease scope.")
        if duration_ms is not None and (type(duration_ms) is not int or duration_ms <= 0):
            raise SyncUsageError("Invalid lease duration.")
        with self._translated(), self._immediate() as conn:
            if self._frozen(conn):
                return None
            now = _utc_now()
            row = conn.execute(
                "SELECT a.session_id, s.workspace_path, a.server_name, a.tool_name, "
                "a.l3_tool_hash, c.path_prefix_hash FROM approvals a "
                "JOIN sessions s USING (session_id) JOIN lease_candidates c USING (approval_id) "
                "WHERE a.approval_id = ? AND a.status = 'PENDING' AND a.expires_at > ? "
                "AND s.fsm_state = 'READY' AND s.closed_at IS NULL",
                (approval_id, now),
            ).fetchone()
            if row is None:
                return None
            session, workspace, server, tool, l3, path_hash = row
            if scope == "path_prefix" and path_hash is None:
                raise SyncUsageError("A path-prefix lease requires a valid top-level path argument.")
            lease_id = uuid.uuid4().hex
            expires = (
                None if duration_ms is None else
                _format_timestamp(_parse_timestamp(now) + timedelta(milliseconds=duration_ms))
            )
            conn.execute(
                "INSERT INTO approval_leases VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                (lease_id, approval_id, session if duration_ms is None else None, workspace,
                 server, tool, l3, scope, path_hash if scope == "path_prefix" else None, now, expires),
            )
            conn.execute(
                "UPDATE approvals SET status = 'APPROVED', decided_at = ?, "
                "decided_by = 'cli', decision_reason = ? WHERE approval_id = ?",
                (now, decision_reason, approval_id),
            )
            return lease_id

    @staticmethod
    def _frozen(conn: sqlite3.Connection) -> bool:
        rows = conn.execute("SELECT singleton, frozen FROM emergency_control").fetchall()
        if rows not in ([(1, 0)], [(1, 1)]):
            raise StateStoreError("Invalid emergency control state.")
        return bool(rows[0][1])

    def is_frozen(self) -> bool:
        with self._translated():
            return self._frozen(self._require_conn())

    def set_emergency_freeze(
        self, frozen: bool, *, terminated_sessions: set[str],
    ) -> tuple[int, int]:
        with self._translated(), self._immediate() as conn:
            self._frozen(conn)
            conn.execute("UPDATE emergency_control SET frozen = ? WHERE singleton = 1", (frozen,))
            if not frozen:
                return 0, 0
            now = _utc_now()
            revoked = conn.execute(
                "UPDATE approval_leases SET revoked_at = ? WHERE revoked_at IS NULL "
                "AND (expires_at > ? OR (expires_at IS NULL AND session_id IN "
                "(SELECT session_id FROM sessions WHERE closed_at IS NULL)))",
                (now, now),
            ).rowcount
            conn.execute(
                "UPDATE approvals SET status = 'CANCELLED', decided_at = ?, "
                "decided_by = 'runtime', decision_reason = 'emergency_freeze' "
                "WHERE status IN ('PENDING', 'APPROVED')", (now,),
            )
            unknown = sum(conn.execute(
                "UPDATE tool_executions SET state = 'UNKNOWN', error_code = -32010 "
                "WHERE session_id = ? AND state = 'DISPATCHED'", (session_id,),
            ).rowcount for session_id in terminated_sessions)
            return revoked, unknown

    def list_leases(self) -> list[dict[str, Any]]:
        with self._translated():
            cursor = self._require_conn().execute(
                "SELECT l.lease_id, l.session_id, l.workspace_path, l.server_name, l.tool_name, "
                "l.l3_tool_hash, l.scope, l.created_at, l.expires_at FROM approval_leases l "
                "LEFT JOIN sessions s ON l.session_id = s.session_id "
                "WHERE l.revoked_at IS NULL AND ((l.expires_at > ?) OR "
                "(l.session_id IS NOT NULL AND s.closed_at IS NULL)) "
                "ORDER BY l.created_at, l.lease_id", (_utc_now(),)
            )
            keys = tuple(column[0] for column in cursor.description)
            return [dict(zip(keys, row, strict=True)) for row in cursor]

    def revoke_leases(self, lease_id: str | None = None) -> int:
        with self._translated(), self._immediate() as conn:
            return conn.execute(
                "UPDATE approval_leases SET revoked_at = ? WHERE revoked_at IS NULL "
                "AND (? IS NULL OR lease_id = ?)", (_utc_now(), lease_id, lease_id),
            ).rowcount

    def invalidate_server_leases(self, server_name: str) -> None:
        with self._translated(), self._immediate() as conn:
            self._invalidate_server_leases(conn, server_name)

    @staticmethod
    def _invalidate_server_leases(conn: sqlite3.Connection, server_name: str) -> None:
        conn.execute(
            "UPDATE approval_leases SET revoked_at = ? WHERE server_name = ? AND revoked_at IS NULL",
            (_utc_now(), server_name),
        )
        conn.execute(
            "DELETE FROM lease_candidates WHERE approval_id IN "
            "(SELECT approval_id FROM approvals WHERE server_name = ?)", (server_name,),
        )

    def invalidate_target_leases(self, server_name: str, kind: str) -> None:
        prefix = f"{kind}:{_TARGET_SUFFIX_GLOB}"
        with self._translated(), self._immediate() as conn:
            now = _utc_now()
            conn.execute(
                "UPDATE approval_leases SET revoked_at = ? WHERE server_name = ? "
                "AND tool_name GLOB ? AND revoked_at IS NULL", (now, server_name, prefix),
            )
            conn.execute(
                "UPDATE approvals SET status = 'CANCELLED', decided_at = ?, decided_by = 'runtime', "
                "decision_reason = 'target_list_changed' WHERE server_name = ? AND tool_name GLOB ? "
                "AND status IN ('PENDING', 'APPROVED')", (now, server_name, prefix),
            )

    def mark_session_targets_unknown(self, session_id: str, *, all_dispatched: bool = False) -> None:
        with self._translated(), self._immediate() as conn:
            self._mark_targets_unknown(conn, session_id, all_dispatched=all_dispatched)

    @staticmethod
    def _mark_targets_unknown(conn: sqlite3.Connection, session_id: str, *,
                              all_dispatched: bool = False) -> list[str]:
        rows = conn.execute(
            "UPDATE tool_executions SET state = 'UNKNOWN', error_code = -32010 "
            "WHERE session_id = ? AND state = 'DISPATCHED' AND "
            "(? OR tool_name GLOB ? OR tool_name GLOB ?) "
            "RETURNING exec_id, server_name, tool_name", (session_id, all_dispatched, *_TARGET_GLOBS),
        ).fetchall()
        now = _utc_now()
        for _, server, target in rows:
            conn.execute(
                "UPDATE approval_leases SET revoked_at = ? WHERE server_name = ? "
                "AND tool_name = ? AND revoked_at IS NULL", (now, server, target),
            )
        return [execution for execution, _, _ in rows]

    def find_lease(
        self, *, session_id: str, server_name: str, tool_name: str, l3_tool_hash: str,
        path_hashes: tuple[str, ...],
    ) -> str | None:
        with self._translated():
            return self._matching_lease(
                self._require_conn(), session_id, server_name, tool_name, l3_tool_hash, path_hashes,
            )

    @staticmethod
    def _matching_lease(
        conn: sqlite3.Connection, session_id: str, server_name: str, tool_name: str,
        l3_tool_hash: str, path_hashes: tuple[str, ...], *, lease_id: str | None = None,
    ) -> str | None:
        rows = conn.execute(
            "SELECT l.lease_id, l.scope, l.path_prefix_hash FROM approval_leases l "
            "JOIN sessions s ON l.workspace_path = s.workspace_path AND l.server_name = s.server_name "
            "WHERE s.session_id = ? AND s.closed_at IS NULL AND s.fsm_state = 'READY' "
            "AND l.server_name = ? AND l.tool_name = ? AND l.l3_tool_hash = ? "
            "AND l.revoked_at IS NULL AND (? IS NULL OR l.lease_id = ?) "
            "AND (l.session_id = ? OR (l.session_id IS NULL AND l.expires_at > ?)) "
            "ORDER BY l.created_at, l.lease_id",
            (session_id, server_name, tool_name, l3_tool_hash, lease_id, lease_id, session_id, _utc_now()),
        )
        return next(
            (row[0] for row in rows if row[1] == "tool" or row[2] in path_hashes),
            None,
        )

    def cancel_session_approvals(
        self,
        session_id: str,
        *,
        decision_reason: str,
        decided_by: str = "runtime",
        decided_at: str | None = None,
    ) -> int:
        """Cancel every PENDING and not-yet-dispatched APPROVED approval of one session."""
        moment = decided_at or _utc_now()
        with self._translated():
            with self._immediate() as conn:
                cursor = conn.execute(
                    "UPDATE approvals SET status = 'CANCELLED', decided_at = ?, decided_by = ?, "
                    "decision_reason = ? WHERE session_id = ? AND status IN ('PENDING', 'APPROVED')",
                    (moment, decided_by, decision_reason, session_id),
                )
        return cursor.rowcount

    def expire_overdue_approvals(
        self,
        *,
        now: str | None = None,
        decided_by: str = "watchdog",
        decision_reason: str = "watchdog_timeout",
    ) -> int:
        """Expire every still-PENDING approval whose `expires_at` has passed."""
        moment = now or _utc_now()
        with self._translated():
            with self._immediate() as conn:
                cursor = conn.execute(
                    "UPDATE approvals SET status = 'EXPIRED', decided_at = ?, decided_by = ?, "
                    "decision_reason = ? WHERE status = 'PENDING' AND expires_at < ?",
                    (moment, decided_by, decision_reason, moment),
                )
        return cursor.rowcount

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        return self._fetch_one("approvals", "approval_id", approval_id)

    def list_approvals(self, *, statuses: Sequence[str] = (), only_unexpired: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM approvals"
        conditions: list[str] = []
        parameters: list[Any] = []
        if statuses:
            marks = ", ".join("?" for _ in statuses)
            conditions.append(f"status IN ({marks})")
            parameters.extend(statuses)
        if only_unexpired:
            conditions.append("expires_at >= ?")
            parameters.append(_utc_now())
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY created_at, rowid"
        with self._translated():
            rows = self._require_conn().execute(query, parameters).fetchall()
        return [self._approval_row(row) for row in rows]

    @staticmethod
    def _approval_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "approval_id": row[0], "session_id": row[1], "server_name": row[2],
            "tool_name": row[3], "l3_tool_hash": row[4], "args_jcs_sha256": row[5],
            "args_preview_redacted": row[6], "status": row[7], "created_at": row[8],
            "expires_at": row[9], "decided_at": row[10], "decided_by": row[11],
            "decision_reason": row[12],
        }

    # -- executions -----------------------------------------------------------------

    def record_execution(
        self,
        exec_id: str,
        *,
        session_id: str,
        server_name: str,
        tool_name: str,
        args_jcs_sha256: str,
        approval_id: str | None = None,
    ) -> None:
        """Insert a PREPARED record before anything has been sent upstream."""
        with self._translated():
            with self._immediate() as conn:
                conn.execute(
                    "INSERT INTO tool_executions (exec_id, session_id, approval_id, server_name, "
                    "tool_name, args_jcs_sha256, state) VALUES (?, ?, ?, ?, ?, ?, 'PREPARED')",
                    (exec_id, session_id, approval_id, server_name, tool_name, args_jcs_sha256),
                )

    def record_direct_dispatch(
        self,
        exec_id: str,
        *,
        session_id: str,
        server_name: str,
        tool_name: str,
        args_jcs_sha256: str,
        dispatched_at: str | None = None,
    ) -> None:
        """Insert a DISPATCHED record for a call that carries no approval (ALLOW flow)."""
        moment = dispatched_at or _utc_now()
        with self._translated():
            with self._immediate() as conn:
                conn.execute(
                    "INSERT INTO tool_executions (exec_id, session_id, approval_id, server_name, "
                    "tool_name, args_jcs_sha256, state, dispatched_at) "
                    "VALUES (?, ?, NULL, ?, ?, ?, 'DISPATCHED', ?)",
                    (exec_id, session_id, server_name, tool_name, args_jcs_sha256, moment),
                )

    def mark_dispatched(self, exec_id: str, *, dispatched_at: str | None = None) -> bool:
        """CAS `PREPARED -> DISPATCHED`; False when the record is missing or not prepared."""
        moment = dispatched_at or _utc_now()
        with self._translated():
            with self._immediate() as conn:
                cursor = conn.execute(
                    "UPDATE tool_executions SET state = 'DISPATCHED', dispatched_at = ? "
                    "WHERE exec_id = ? AND state = 'PREPARED'",
                    (moment, exec_id),
                )
        return cursor.rowcount > 0

    def finish_execution(
        self,
        exec_id: str,
        *,
        state: str,
        error_code: int | None = None,
        finished_at: str | None = None,
    ) -> bool:
        """CAS `DISPATCHED -> COMPLETED | FAILED` once the upstream has answered."""
        if state not in ("COMPLETED", "FAILED"):
            raise ValueError(f"An execution cannot be finished into '{state}'.")
        moment = finished_at or _utc_now()
        with self._translated():
            with self._immediate() as conn:
                cursor = conn.execute(
                    "UPDATE tool_executions SET state = ?, error_code = ?, finished_at = ? "
                    "WHERE exec_id = ? AND state = 'DISPATCHED'",
                    (state, error_code, moment, exec_id),
                )
        return cursor.rowcount > 0

    def fail_prepared_execution(
        self, exec_id: str, *, error_code: int | None = None, finished_at: str | None = None
    ) -> bool:
        """CAS `PREPARED -> FAILED`: the approval was refused, so nothing was dispatched."""
        moment = finished_at or _utc_now()
        with self._translated():
            with self._immediate() as conn:
                cursor = conn.execute(
                    "UPDATE tool_executions SET state = 'FAILED', error_code = ?, finished_at = ? "
                    "WHERE exec_id = ? AND state = 'PREPARED'",
                    (error_code, moment, exec_id),
                )
        return cursor.rowcount > 0

    def dispatch_execution(
        self,
        *,
        session_id: str | None = None,
        server_name: str,
        tool_name: str,
        args_jcs_sha256: str,
        exec_id: str | None = None,
        approval_id: str | None = None,
        dispatched_at: str | None = None,
        lease_id: str | None = None,
        l3_tool_hash: str = "",
        path_hashes: tuple[str, ...] = (),
    ) -> tuple[str, str | None]:
        """The pre-dispatch transaction of SPEC-v0.2 §6.1, atomically:

        1. re-check that no unresolved `UNKNOWN` record exists for this exact call;
        2. put the execution into `DISPATCHED` (inserting a fresh record for an ALLOW
           call without one -- `session_id` names the dispatching session -- or
           advancing the approval's `PREPARED` record);
        3. when the call carries an approval, CAS it `APPROVED -> CONSUMED`.

        Returns `(exec_id, None)` once the transaction has committed -- only then may the
        frame be written to the upstream -- or `(assigned_exec_id, blocking_exec_id)` when
        the UNKNOWN gate refused (nothing was written; the caller answers -32010). Raises
        `ApprovalRaceLostError` when the approval's consume CAS loses.
        """
        moment = dispatched_at or _utc_now()
        with self._translated():
            with self._immediate() as conn:
                blocker = conn.execute(
                    "SELECT exec_id FROM tool_executions WHERE server_name = ? AND tool_name = ? "
                    "AND args_jcs_sha256 = ? AND state = 'UNKNOWN' ORDER BY rowid LIMIT 1",
                    (server_name, tool_name, args_jcs_sha256),
                ).fetchone()
                if blocker is not None:
                    return exec_id or uuid.uuid4().hex, blocker[0]
                if self._frozen(conn):
                    raise EmergencyFrozenError("Drongo is frozen.")
                if lease_id is not None and (
                    session_id is None or exec_id is not None or approval_id is not None
                    or self._matching_lease(
                        conn, session_id, server_name, tool_name, l3_tool_hash,
                        path_hashes, lease_id=lease_id,
                    ) is None
                ):
                    raise ApprovalRaceLostError("Approval lease is no longer active for the call.")
                if exec_id is None:
                    if session_id is None:
                        raise SyncUsageError(
                            "An ALLOW dispatch needs the dispatching session's id."
                        )
                    exec_id = uuid.uuid4().hex
                    conn.execute(
                        "INSERT INTO tool_executions (exec_id, session_id, approval_id, "
                        "server_name, tool_name, args_jcs_sha256, state, dispatched_at, lease_id) "
                        "VALUES (?, ?, ?, ?, ?, ?, 'DISPATCHED', ?, ?)",
                        (
                            exec_id, session_id, approval_id,
                            server_name, tool_name, args_jcs_sha256, moment, lease_id,
                        ),
                    )
                else:
                    cursor = conn.execute(
                        "UPDATE tool_executions SET state = 'DISPATCHED', dispatched_at = ? "
                        "WHERE exec_id = ? AND state = 'PREPARED'",
                        (moment, exec_id),
                    )
                    if cursor.rowcount == 0:
                        raise ApprovalRaceLostError(
                            f"execution '{exec_id}' is no longer PREPARED; refusing to dispatch"
                        )
                if approval_id is not None:
                    cursor = conn.execute(
                        "UPDATE approvals SET status = 'CONSUMED', decided_at = ?, "
                        "decided_by = 'runtime', decision_reason = 'dispatched' "
                        "WHERE approval_id = ? AND status = 'APPROVED'",
                        (moment, approval_id),
                    )
                    if cursor.rowcount == 0:
                        raise ApprovalRaceLostError(
                            f"approval '{approval_id}' is no longer APPROVED; refusing to dispatch"
                        )
        return exec_id, None

    def resolve_execution(self, exec_id: str, *, note: str, resolved_at: str | None = None) -> bool:
        """CAS `UNKNOWN -> RESOLVED` with the human's verification note; False otherwise."""
        if not note.strip():
            raise ValueError("A resolution note is required and must not be blank.")
        moment = resolved_at or _utc_now()
        with self._translated():
            with self._immediate() as conn:
                cursor = conn.execute(
                    "UPDATE tool_executions SET state = 'RESOLVED', resolution_note = ?, "
                    "finished_at = COALESCE(finished_at, ?) "
                    "WHERE exec_id = ? AND state = 'UNKNOWN'",
                    (note, moment, exec_id),
                )
        return cursor.rowcount > 0

    def get_execution(self, exec_id: str) -> dict[str, Any] | None:
        return self._fetch_one("tool_executions", "exec_id", exec_id)

    def list_executions(self, *, states: Sequence[str] = ()) -> list[dict[str, Any]]:
        query = "SELECT * FROM tool_executions"
        parameters: list[Any] = []
        if states:
            marks = ", ".join("?" for _ in states)
            query += f" WHERE state IN ({marks})"
            parameters.extend(states)
        query += " ORDER BY rowid"
        with self._translated():
            rows = self._require_conn().execute(query, parameters).fetchall()
        return [self._execution_row(row) for row in rows]

    @staticmethod
    def _execution_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "exec_id": row[0], "session_id": row[1], "approval_id": row[2],
            "server_name": row[3], "tool_name": row[4], "args_jcs_sha256": row[5],
            "state": row[6], "dispatched_at": row[7], "finished_at": row[8],
            "error_code": row[9], "resolution_note": row[10], "lease_id": row[11],
        }

    def unknown_blockers(self, server_name: str, tool_name: str, args_jcs_sha256: str) -> list[dict[str, Any]]:
        """Unresolved UNKNOWN records for this exact call, across every session."""
        with self._translated():
            rows = self._require_conn().execute(
                "SELECT * FROM tool_executions WHERE server_name = ? AND tool_name = ? "
                "AND args_jcs_sha256 = ? AND state = 'UNKNOWN' ORDER BY rowid",
                (server_name, tool_name, args_jcs_sha256),
            ).fetchall()
        return [self._execution_row(row) for row in rows]

    def _fetch_one(self, table: str, key_column: str, key: str) -> dict[str, Any] | None:
        if table not in _OUR_TABLES or key_column not in _EXPECTED_COLUMNS[table]:
            raise ValueError(f"Unknown record table '{table}.{key_column}'.")
        row = self._require_conn().execute(
            f"SELECT * FROM {table} WHERE {key_column} = ?", (key,)
        ).fetchone()
        if row is None:
            return None
        return self._approval_row(row) if table == "approvals" else self._execution_row(row)

    # -- crash sweep and retention ---------------------------------------------------

    def sweep(self, *, now: str | None = None) -> list[str]:
        """Close sessions of dead processes, turn their DISPATCHED records into UNKNOWN,
        and drop terminal records older than the retention window.

        Returns the exec_ids that became UNKNOWN in this sweep. A record whose session
        still runs (or whose liveness cannot be determined) is never touched.
        """
        moment = now or _utc_now()
        swept: list[str] = []
        with self._translated():
            with self._immediate() as conn:
                dead = [
                    session_id
                    for session_id, pid in conn.execute(
                        "SELECT session_id, pid FROM sessions WHERE closed_at IS NULL"
                    ).fetchall()
                    if not _pid_alive(pid)
                ]
                for session_id in dead:
                    conn.execute(
                        "UPDATE sessions SET fsm_state = 'CLOSED', closed_at = ?, heartbeat_at = ? "
                        "WHERE session_id = ? AND closed_at IS NULL",
                        (moment, moment, session_id),
                    )
                for (session_id,) in conn.execute(
                    "SELECT DISTINCT e.session_id FROM tool_executions e JOIN sessions s USING (session_id) "
                    "WHERE e.state = 'DISPATCHED' AND s.closed_at IS NOT NULL AND "
                    "(e.tool_name GLOB ? OR e.tool_name GLOB ?)", _TARGET_GLOBS,
                ).fetchall():
                    swept.extend(self._mark_targets_unknown(conn, session_id))
                candidates = conn.execute(
                    "SELECT e.exec_id FROM tool_executions e JOIN sessions s USING (session_id) "
                    "WHERE e.state = 'DISPATCHED' AND s.closed_at IS NOT NULL"
                ).fetchall()
                for (exec_id,) in candidates:
                    cursor = conn.execute(
                        "UPDATE tool_executions SET state = 'UNKNOWN' "
                        "WHERE exec_id = ? AND state = 'DISPATCHED'",
                        (exec_id,),
                    )
                    if cursor.rowcount > 0:
                        swept.append(exec_id)
                cutoff = _format_timestamp(_parse_timestamp(moment) - timedelta(days=EXECUTION_RETENTION_DAYS))
                conn.execute(
                    "DELETE FROM tool_executions WHERE state IN (?, ?, ?) "
                    "AND finished_at IS NOT NULL AND finished_at < ?",
                    (*TERMINAL_EXECUTION_STATES, cutoff),
                )
        return swept


def count_unknown_executions(state_dir: Path) -> int:
    """Read the current count without sweeping, creating or migrating the ledger."""
    path = state_dir / STATE_DB_FILENAME
    if not path.exists():
        return 0
    try:
        conn = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)
        try:
            return conn.execute(
                "SELECT count(*) FROM tool_executions WHERE state = 'UNKNOWN'"
            ).fetchone()[0]
        finally:
            conn.close()
    except sqlite3.Error:
        raise StateStoreError("Cannot read UNKNOWN executions from the state database.") from None
