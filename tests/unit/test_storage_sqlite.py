"""Unit tests for `storage.sqlite_state`: migrations, permissions, CAS lifecycles, the
crash sweep and retention (SPEC-v0.2 §4, §6)."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import stat
import threading
from pathlib import Path
from typing import Iterator

import pytest

from drongo.storage import ApprovalRaceLostError, SQLiteWALStateStore, StateStoreError, SyncUsageError
from drongo.storage.state import StateTransition, VerificationRecord

FUTURE = "2099-01-01T00:00:00.000000Z"
NOW = "2026-06-01T12:00:00.000000Z"
OLD = "2026-01-01T12:00:00.000000Z"
L3_HASH = "sha256:" + "a" * 64
ARGS_HASH = "sha256:" + "b" * 64
OTHER_ARGS_HASH = "sha256:" + "c" * 64


@contextlib.contextmanager
def raw_db(path: Path) -> Iterator[sqlite3.Connection]:
    """A raw connection to the database file, committed and closed on exit."""
    conn = sqlite3.connect(path)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _raise_os_error(exc: BaseException):
    def kill(pid: int, sig: int) -> None:
        raise exc

    return kill


@pytest.fixture
def dead_pid(monkeypatch: pytest.MonkeyPatch) -> int:
    """A pid the sweep must treat as dead: `os.kill` reports exactly this one gone, and
    every other pid (including the test process itself) still answers for real."""
    value = 424242
    real_kill = os.kill

    def selective(pid: int, sig: int) -> None:
        if pid == value:
            raise ProcessLookupError
        real_kill(pid, sig)

    monkeypatch.setattr(os, "kill", selective)
    return value


def _store(tmp_path: Path, **kwargs) -> SQLiteWALStateStore:
    return SQLiteWALStateStore(tmp_path / "state", **kwargs)


def _session(store: SQLiteWALStateStore, server: str = "mock") -> str:
    return store.open_session(server, profile="default", mode="live").session_id


def _approval(store: SQLiteWALStateStore, session: str, approval_id: str = "a1") -> None:
    store.record_approval(
        approval_id,
        session_id=session,
        server_name="mock",
        tool_name="write_file",
        l3_tool_hash=L3_HASH,
        args_jcs_sha256=ARGS_HASH,
        args_preview_redacted='{"path": "[REDACTED]"}',
        created_at=NOW,
        expires_at=FUTURE,
    )


@pytest.fixture
def store(tmp_path: Path) -> SQLiteWALStateStore:
    box = _store(tmp_path)
    yield box
    box.close()


# -- opening, permissions, migration ---------------------------------------------------


def test_first_open_creates_private_files_and_is_idempotent(tmp_path: Path) -> None:
    ambient = os.umask(0o022)  # a permissive umask must not leak into the private files
    try:
        box = _store(tmp_path)
    finally:
        os.umask(ambient)
    state_dir = tmp_path / "state"

    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((state_dir / "state.db").stat().st_mode) == 0o600

    with raw_db(state_dir / "state.db") as conn:
        assert [row[0] for row in conn.execute("SELECT version FROM schema_migrations")] == [1, 2, 3]
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"sessions", "approvals", "tool_executions"} <= tables
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"

    box2 = _store(tmp_path)  # reopening applies nothing and changes no version rows
    box2.close()
    with raw_db(state_dir / "state.db") as conn:
        assert [row[0] for row in conn.execute("SELECT version FROM schema_migrations")] == [1, 2, 3]
    box.close()


def test_existing_files_are_enforced_to_private_modes_on_every_open(tmp_path: Path) -> None:
    box = _store(tmp_path)
    session = _session(box)
    box.record_execution("e1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    state_dir = tmp_path / "state"
    box.close()

    (state_dir / "state.db").chmod(0o644)
    reopened = _store(tmp_path)
    assert stat.S_IMODE((state_dir / "state.db").stat().st_mode) == 0o600
    reopened.close()


def test_wal_sidecars_are_private_while_connections_are_open(tmp_path: Path) -> None:
    box = _store(tmp_path)
    _session(box)  # a write, so the -wal / -shm sidecars exist
    state_dir = tmp_path / "state"
    for suffix in ("-wal", "-shm"):
        assert (state_dir / f"state.db{suffix}").exists()
        assert stat.S_IMODE((state_dir / f"state.db{suffix}").stat().st_mode) == 0o600
    box.close()
    # A clean close checkpoints and removes the sidecars; the main file keeps its mode.
    assert not (state_dir / "state.db-wal").exists()
    assert stat.S_IMODE((state_dir / "state.db").stat().st_mode) == 0o600


def test_concurrent_first_starts_migrate_once(tmp_path: Path) -> None:
    """Two stores opening the same fresh database serialize; the schema exists exactly once."""
    barrier = threading.Barrier(2)
    errors: list[Exception] = []

    def start() -> None:
        try:
            barrier.wait()
            box = _store(tmp_path)
            box.open_session("mock", profile="default", mode="live")
            box.close()
        except Exception as exc:  # noqa: BLE001 -- collected here, judged by the assertion below
            errors.append(exc)

    threads = [threading.Thread(target=start) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    with raw_db(tmp_path / "state" / "state.db") as conn:
        assert [row[0] for row in conn.execute("SELECT version FROM schema_migrations")] == [1, 2, 3]
        assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 2


# -- the StateStore contract -------------------------------------------------------------


def test_sessions_track_state_integrity_and_heartbeats(store: SQLiteWALStateStore) -> None:
    session = _session(store, server="mock")
    assert store.get_session(session).state == "STARTING"
    assert store.get_session(session).integrity_verified is False

    heartbeat_before = store.list_sessions()[0]["heartbeat_at"]
    store.record_transition(session, StateTransition("STARTING", "READY", "ok", NOW), integrity_verified=True)
    refreshed = store.get_session(session)
    assert (refreshed.state, refreshed.integrity_verified) == ("READY", True)

    store.record_verification(session, VerificationRecord("initial", "ok", {}, NOW))
    assert store.list_sessions()[0]["heartbeat_at"] >= heartbeat_before

    store.record_transition(session, StateTransition("READY", "CLOSED", "client closed", NOW), integrity_verified=False)
    closed = store.get_session(session)
    assert (closed.state, closed.integrity_verified) == ("CLOSED", False)
    assert store.list_sessions()[0]["closed_at"] is not None

    for call in (
        lambda: store.record_transition(
            session, StateTransition("CLOSED", "STARTING", "no", NOW), integrity_verified=False
        ),
        lambda: store.record_verification(session, VerificationRecord("initial", "ok", {}, NOW)),
    ):
        with pytest.raises(KeyError, match="closed session"):
            call()
    with pytest.raises(ValueError, match="outcome"):
        store.record_verification(session, VerificationRecord("initial", "bogus", {}, NOW))

    assert store.latest_session("mock").session_id == session
    assert store.latest_session("other") is None
    assert store.get_session("missing") is None


def test_a_drift_reason_survives_the_close_transition(store: SQLiteWALStateStore) -> None:
    session = _session(store)
    store.record_transition(
        session, StateTransition("STARTING", "DRIFT_LOCKED", "L1 drifted", NOW), integrity_verified=False
    )
    assert store.get_session(session).drift_reason == "L1 drifted"
    store.record_transition(
        session, StateTransition("DRIFT_LOCKED", "CLOSED", "client closed", NOW), integrity_verified=False
    )
    assert store.get_session(session).drift_reason == "L1 drifted"


def test_sessions_record_the_store_process_and_workspace(tmp_path: Path) -> None:
    box = _store(tmp_path, workspace_path="/tmp/workspace", pid=4242)
    box.open_session("mock", profile="default", mode="live")
    record = box.list_sessions()[0]
    assert (record["pid"], record["workspace_path"]) == (4242, "/tmp/workspace")
    box.close()


def test_a_closed_store_refuses_work(store: SQLiteWALStateStore) -> None:
    store.close()
    with pytest.raises(StateStoreError, match="closed"):
        store.list_sessions()
    with pytest.raises(StateStoreError, match="closed"):
        store.get_session("anything")


# -- approvals ----------------------------------------------------------------------------


def test_approval_decisions_are_single_shot(store: SQLiteWALStateStore) -> None:
    session = _session(store)
    _approval(store, session)

    assert store.get_approval("a1")["status"] == "PENDING"
    assert store.decide_approval("a1", status="APPROVED", decided_by="cli") is True
    decided = store.get_approval("a1")
    assert (decided["status"], decided["decided_by"]) == ("APPROVED", "cli")

    for status in ("APPROVED", "DENIED", "EXPIRED", "CANCELLED"):
        assert store.decide_approval("a1", status=status, decided_by="cli") is False  # no longer PENDING
    assert store.decide_approval("missing", status="APPROVED", decided_by="cli") is False
    with pytest.raises(ValueError, match="cannot be decided"):
        store.decide_approval("a1", status="CONSUMED", decided_by="cli")

    assert store.consume_approval("a1") is True
    assert store.get_approval("a1")["status"] == "CONSUMED"
    assert store.consume_approval("a1") is False
    assert store.consume_approval("missing") is False


def test_cancel_session_approvals_covers_pending_and_approved(store: SQLiteWALStateStore) -> None:
    session = _session(store)
    _approval(store, session, "p1")
    _approval(store, session, "p2")
    store.decide_approval("p2", status="APPROVED", decided_by="cli")
    _approval(store, session, "p3")
    store.decide_approval("p3", status="DENIED", decided_by="cli")

    assert store.cancel_session_approvals(session, decision_reason="reverify") == 2
    statuses = {record["approval_id"]: record["status"] for record in store.list_approvals()}
    assert statuses == {"p1": "CANCELLED", "p2": "CANCELLED", "p3": "DENIED"}
    cancelled = store.get_approval("p1")
    assert (cancelled["decided_by"], cancelled["decision_reason"]) == ("runtime", "reverify")


def test_overdue_pending_approvals_expire(store: SQLiteWALStateStore) -> None:
    session = _session(store)
    _approval(store, session, "later")
    store.record_approval(
        "overdue",
        session_id=session,
        server_name="mock",
        tool_name="write_file",
        l3_tool_hash=L3_HASH,
        args_jcs_sha256=ARGS_HASH,
        args_preview_redacted="{}",
        created_at=OLD,
        expires_at=OLD,
    )

    assert store.expire_overdue_approvals(now=NOW) == 1
    statuses = {record["approval_id"]: record["status"] for record in store.list_approvals()}
    assert statuses == {"later": "PENDING", "overdue": "EXPIRED"}
    expired = store.get_approval("overdue")
    assert (expired["decided_by"], expired["decision_reason"]) == ("watchdog", "watchdog_timeout")


def test_approval_references_must_exist(store: SQLiteWALStateStore) -> None:
    with pytest.raises(StateStoreError, match="state database"):
        _approval(store, "no-such-session")


# -- executions ----------------------------------------------------------------------------


def test_execution_lifecycle_follows_the_ledger_transitions(store: SQLiteWALStateStore) -> None:
    session = _session(store)
    store.record_execution("e1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)

    assert store.mark_dispatched("e1") is True
    assert store.mark_dispatched("e1") is False  # only PREPARED records dispatch
    assert store.finish_execution("e1", state="COMPLETED") is True
    assert store.finish_execution("e1", state="FAILED") is False
    assert store.get_execution("e1")["state"] == "COMPLETED"

    store.record_execution("e2", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    assert store.fail_prepared_execution("e2", error_code=-32006) is True
    record = store.get_execution("e2")
    assert (record["state"], record["error_code"]) == ("FAILED", -32006)

    store.record_direct_dispatch("e3", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    assert store.get_execution("e3")["dispatched_at"] is not None
    assert store.finish_execution("e3", state="FAILED", error_code=-32002) is True

    store.record_direct_dispatch("e4", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    with pytest.raises(ValueError, match="cannot be finished"):
        store.finish_execution("e4", state="UNKNOWN")


def test_resolve_only_moves_unknown_records(store: SQLiteWALStateStore) -> None:
    session = _session(store)
    store.record_direct_dispatch("e1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    assert store.resolve_execution("e1", note="checked") is False  # DISPATCHED, not UNKNOWN

    with pytest.raises(ValueError, match="blank"):
        store.resolve_execution("e1", note="   ")
    assert store.resolve_execution("missing", note="checked") is False


def test_unknown_blockers_span_sessions(store: SQLiteWALStateStore, dead_pid: int) -> None:
    doomed = SQLiteWALStateStore(store.state_dir, pid=dead_pid)
    dead_session = doomed.open_session("mock", profile="default", mode="live").session_id
    doomed.record_direct_dispatch("e1", session_id=dead_session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    doomed.close()

    assert store.sweep(now=NOW) == ["e1"]
    assert [record["exec_id"] for record in store.unknown_blockers("mock", "write_file", ARGS_HASH)] == ["e1"]
    assert store.unknown_blockers("mock", "write_file", OTHER_ARGS_HASH) == []
    assert store.unknown_blockers("mock", "read_file", ARGS_HASH) == []

    assert store.resolve_execution("e1", note="checked") is True
    assert store.unknown_blockers("mock", "write_file", ARGS_HASH) == []


# -- the crash sweep -------------------------------------------------------------------------


def test_sweep_closes_dead_sessions_marks_their_dispatches_and_keeps_live_ones(
    store: SQLiteWALStateStore, dead_pid: int
) -> None:
    mine = _session(store)  # this process is alive
    store.record_direct_dispatch("live", session_id=mine, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)

    doomed = SQLiteWALStateStore(store.state_dir, pid=dead_pid)
    dead = doomed.open_session("mock", profile="default", mode="live").session_id
    doomed.record_direct_dispatch("dead", session_id=dead, server_name="mock", tool_name="delete_file", args_jcs_sha256=ARGS_HASH)
    doomed.close()

    assert store.sweep(now=NOW) == ["dead"]
    sessions = {record["session_id"]: record for record in store.list_sessions()}
    assert sessions[mine]["fsm_state"] == "STARTING" and sessions[mine]["closed_at"] is None
    assert (sessions[dead]["fsm_state"], sessions[dead]["closed_at"]) == ("CLOSED", NOW)
    records = {record["exec_id"]: record["state"] for record in store.list_executions()}
    assert records == {"live": "DISPATCHED", "dead": "UNKNOWN"}

    assert store.sweep(now=NOW) == []  # idempotent
    assert store.get_execution("dead")["finished_at"] is None  # UNKNOWN keeps the outcome open


def test_sweep_keeps_records_of_live_and_unclear_pids(store: SQLiteWALStateStore, monkeypatch: pytest.MonkeyPatch) -> None:
    session = _session(store)
    store.record_direct_dispatch("e1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)

    with monkeypatch.context() as unclear:
        unclear.setattr(os, "kill", _raise_os_error(PermissionError()))
        assert store.sweep(now=NOW) == []  # the process exists but cannot be signalled: keep
    assert store.get_execution("e1")["state"] == "DISPATCHED"

    with monkeypatch.context() as gone:
        gone.setattr(os, "kill", _raise_os_error(ProcessLookupError()))
        assert store.sweep(now=NOW) == ["e1"]  # definitively gone -> UNKNOWN
    assert store.get_execution("e1")["state"] == "UNKNOWN"


def test_a_never_positive_pid_counts_as_dead(tmp_path: Path) -> None:
    box = SQLiteWALStateStore(tmp_path / "state", pid=-5)
    session = box.open_session("mock", profile="default", mode="live").session_id
    box.record_direct_dispatch("e1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)

    witness = _store(tmp_path)
    assert witness.sweep(now=NOW) == ["e1"]
    witness.close()
    box.close()


# -- retention --------------------------------------------------------------------------------


def test_sweep_prunes_only_old_terminal_records(store: SQLiteWALStateStore, dead_pid: int) -> None:
    session = _session(store)
    for exec_id, state, finished in (
        ("old-completed", "COMPLETED", OLD),
        ("recent-completed", "COMPLETED", NOW),
        ("old-failed", "FAILED", OLD),
        ("stuck", "DISPATCHED", None),
    ):
        store.record_direct_dispatch(exec_id, session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
        if state != "DISPATCHED":
            assert store.finish_execution(exec_id, state=state, finished_at=finished) is True

    # A resolved record of the same age: it lives in a dead session, so a sweep UNKNOWNs it first.
    doomed = SQLiteWALStateStore(store.state_dir, pid=dead_pid)
    dead = doomed.open_session("mock", profile="default", mode="live").session_id
    doomed.record_direct_dispatch("resolved-recent", session_id=dead, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    doomed.close()
    assert store.sweep(now=NOW) == ["resolved-recent"]
    assert store.resolve_execution("resolved-recent", note="checked", resolved_at=NOW) is True

    store.sweep(now=NOW)

    records = {record["exec_id"]: record["state"] for record in store.list_executions()}
    assert records == {
        "recent-completed": "COMPLETED",  # inside the retention window
        "resolved-recent": "RESOLVED",  # resolved within the window, so kept for the audit trail
        "stuck": "DISPATCHED",  # never pruned while the outcome is open
    }
    # pruned: old-completed and old-failed (terminal and finished more than 7 days ago)


def test_retention_counts_from_the_finish_not_the_dispatch(store: SQLiteWALStateStore, dead_pid: int) -> None:
    session = _session(store)
    store.record_direct_dispatch("e1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    assert store.finish_execution("e1", state="COMPLETED", finished_at=OLD) is True

    doomed = SQLiteWALStateStore(store.state_dir, pid=dead_pid)
    dead = doomed.open_session("mock", profile="default", mode="live").session_id
    doomed.record_direct_dispatch("e2", session_id=dead, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    doomed.close()
    assert store.sweep(now=OLD) == ["e2"]  # the session of e2 is dead by then

    store.sweep(now=NOW)  # finished long ago -> pruned, even though dispatch happened "recently"
    records = {record["exec_id"]: record["state"] for record in store.list_executions()}
    assert records == {"e2": "UNKNOWN"}  # UNKNOWN is never pruned, however old


# -- corruption is refused, never repaired -------------------------------------------------


@pytest.fixture
def valid_db_bytes(tmp_path: Path) -> bytes:
    box = _store(tmp_path)
    box.close()
    return (tmp_path / "state" / "state.db").read_bytes()


def _break(db_path: Path, breaker: str, original: bytes) -> None:
    if breaker == "junk":
        db_path.write_bytes(b"this is not a database at all" * 8)
    elif breaker == "truncate":
        db_path.write_bytes(original[: len(original) // 2])
    elif breaker == "no-migrations":
        with raw_db(db_path) as conn:
            conn.execute("DROP TABLE schema_migrations")
    elif breaker == "version-99":
        with raw_db(db_path) as conn:
            conn.execute("INSERT INTO schema_migrations VALUES (99, '2026-01-01T00:00:00Z')")
    elif breaker == "missing-column":
        with raw_db(db_path) as conn:
            for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('schema_migrations', 'sqlite_sequence')").fetchall():
                conn.execute(f"DROP TABLE {name}")
            conn.execute("DELETE FROM schema_migrations")
            # sessions and approvals keep their real shape; only tool_executions is crippled,
            # so the refusal is about columns, not about missing tables.
            conn.execute(
                "CREATE TABLE sessions (session_id TEXT PRIMARY KEY, server_name TEXT, workspace_path TEXT, "
                "profile_name TEXT, fsm_state TEXT, drift_reason TEXT, pid INTEGER, started_at TEXT, "
                "heartbeat_at TEXT, closed_at TEXT)"
            )
            conn.execute(
                "CREATE TABLE approvals (approval_id TEXT PRIMARY KEY, session_id TEXT, server_name TEXT, "
                "tool_name TEXT, l3_tool_hash TEXT, args_jcs_sha256 TEXT, args_preview_redacted TEXT, "
                "status TEXT, created_at TEXT, expires_at TEXT, decided_at TEXT, decided_by TEXT, decision_reason TEXT)"
            )
            conn.execute("CREATE TABLE tool_executions (exec_id TEXT PRIMARY KEY, state TEXT)")
            conn.execute("INSERT INTO schema_migrations VALUES (1, '2026-01-01T00:00:00Z')")
    elif breaker == "stranger-tables":
        with raw_db(db_path) as conn:
            conn.execute("CREATE TABLE not_ours (x INTEGER)")
    else:  # pragma: no cover -- guards the parametrize list
        raise AssertionError(f"unknown breaker {breaker}")


@pytest.mark.parametrize(
    "breaker, reason",
    [
        ("junk", "not a usable state database"),
        ("truncate", "not a usable state database"),
        ("no-migrations", "no schema_migrations record"),
        ("version-99", "newer Drongo"),
        ("missing-column", "do not match schema version"),
        ("stranger-tables", "not Drongo's"),
    ],
)
def test_broken_databases_are_refused_byte_for_byte(
    tmp_path: Path, valid_db_bytes: bytes, breaker: str, reason: str
) -> None:
    db_path = tmp_path / "state" / "state.db"
    _break(db_path, breaker, valid_db_bytes)
    before = db_path.read_bytes()

    with pytest.raises(StateStoreError, match=reason):
        _store(tmp_path)

    assert db_path.read_bytes() == before  # refused without touching a single byte


def test_an_empty_file_is_a_fresh_database_not_corruption(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "state.db").write_bytes(b"")  # what a crashed first touch can leave behind

    box = _store(tmp_path)
    assert box.list_sessions() == []
    box.close()
    assert stat.S_IMODE((state_dir / "state.db").stat().st_mode) == 0o600


def test_the_ledger_rows_are_plain_json(store: SQLiteWALStateStore) -> None:
    session = _session(store)
    _approval(store, session)
    store.record_direct_dispatch("e1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    for record in store.list_executions() + store.list_approvals() + store.list_sessions():
        assert json.dumps(record)  # every column is JSON-serialisable data, ready for --json output


# -- the pre-dispatch transaction (SPEC-v0.2 §6.1) ------------------------------------------


def test_dispatch_inserts_a_dispatched_record_for_an_allow_call(store: SQLiteWALStateStore) -> None:
    session = _session(store)

    exec_id, blocked_by = store.dispatch_execution(
        session_id=session, server_name="mock", tool_name="read_file", args_jcs_sha256=ARGS_HASH
    )

    assert blocked_by is None and exec_id
    record = store.get_execution(exec_id)
    assert (record["state"], record["session_id"], record["dispatched_at"]) == (
        "DISPATCHED", session, record["dispatched_at"],
    )
    assert record["dispatched_at"] is not None


def test_dispatch_advance_an_approved_preparation_atomically(store: SQLiteWALStateStore) -> None:
    session = _session(store)
    _approval(store, session, "a1")
    store.decide_approval("a1", status="APPROVED", decided_by="cli")
    store.record_execution("e1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH, approval_id="a1")

    exec_id, blocked_by = store.dispatch_execution(
        session_id=session, server_name="mock", tool_name="write_file",
        args_jcs_sha256=ARGS_HASH, exec_id="e1", approval_id="a1",
    )

    assert (exec_id, blocked_by) == ("e1", None)
    assert store.get_execution("e1")["state"] == "DISPATCHED"
    assert store.get_approval("a1")["status"] == "CONSUMED"


def test_dispatch_refuses_when_the_approval_lost_the_race(store: SQLiteWALStateStore) -> None:
    session = _session(store)
    _approval(store, session, "a1")
    store.decide_approval("a1", status="DENIED", decided_by="cli")
    store.record_execution("e1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH, approval_id="a1")

    with pytest.raises(ApprovalRaceLostError, match="no longer APPROVED"):
        store.dispatch_execution(
            session_id=session, server_name="mock", tool_name="write_file",
            args_jcs_sha256=ARGS_HASH, exec_id="e1", approval_id="a1",
        )
    assert store.get_execution("e1")["state"] == "PREPARED"  # nothing moved


def test_dispatch_without_session_or_exec_id_is_a_usage_error(store: SQLiteWALStateStore) -> None:
    with pytest.raises(SyncUsageError, match="session's id"):
        store.dispatch_execution(server_name="mock", tool_name="read_file", args_jcs_sha256=ARGS_HASH)


def test_dispatch_returns_the_blocking_unknown_record(store: SQLiteWALStateStore, dead_pid: int) -> None:
    session = _session(store)
    doomed = SQLiteWALStateStore(store.state_dir, pid=dead_pid)
    dead = doomed.open_session("mock", profile="default", mode="live").session_id
    doomed.record_direct_dispatch("stuck", session_id=dead, server_name="mock", tool_name="read_file", args_jcs_sha256=ARGS_HASH)
    doomed.close()
    store.sweep(now=NOW)  # stuck -> UNKNOWN

    assigned, blocked_by = store.dispatch_execution(
        session_id=session, server_name="mock", tool_name="read_file", args_jcs_sha256=ARGS_HASH
    )

    assert blocked_by == "stuck"
    records = {record["exec_id"]: record["state"] for record in store.list_executions()}
    assert records == {"stuck": "UNKNOWN"}  # the refused call left no record behind
