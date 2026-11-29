"""GT-36: a broken ledger is refused, never repaired (SPEC-v0.2 §10.2).

For each kind of damage -- a file that is not a database, a truncated one, a schema
without its migration record, a version from a newer Drongo, missing tables or columns,
stranger tables -- `drongo state list` fails with exit code 5 and `drongo wrap` fails
with exit code 3. The database file stays byte-for-byte identical, no memory fallback
takes over, and nothing is registered or audited.
"""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest
from conftest import DrongoSandbox
from drongo.storage import SQLiteWALStateStore

SESSIONS_DDL = (
    "CREATE TABLE sessions (session_id TEXT PRIMARY KEY, server_name TEXT, workspace_path TEXT, "
    "profile_name TEXT, fsm_state TEXT, drift_reason TEXT, pid INTEGER, started_at TEXT, "
    "heartbeat_at TEXT, closed_at TEXT)"
)
APPROVALS_DDL = (
    "CREATE TABLE approvals (approval_id TEXT PRIMARY KEY, session_id TEXT, server_name TEXT, "
    "tool_name TEXT, l3_tool_hash TEXT, args_jcs_sha256 TEXT, args_preview_redacted TEXT, "
    "status TEXT, created_at TEXT, expires_at TEXT, decided_at TEXT, decided_by TEXT, decision_reason TEXT)"
)


def _break(db_path: Path, breaker: str) -> None:
    if breaker == "junk":
        db_path.write_bytes(b"this is not a database at all" * 16)
    elif breaker == "truncate":
        healthy = db_path.read_bytes()
        db_path.write_bytes(healthy[: len(healthy) // 2])
    elif breaker == "no-migrations":
        conn = sqlite3.connect(db_path)
        with conn:
            conn.execute("DROP TABLE schema_migrations")
        conn.close()
    elif breaker == "version-99":
        conn = sqlite3.connect(db_path)
        with conn:
            conn.execute("INSERT INTO schema_migrations VALUES (99, '2026-01-01T00:00:00Z')")
        conn.close()
    elif breaker == "missing-column":
        conn = sqlite3.connect(db_path)
        with conn:
            for (name,) in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('schema_migrations', 'sqlite_sequence')"
            ).fetchall():
                conn.execute(f"DROP TABLE {name}")
            conn.execute("DELETE FROM schema_migrations")
            conn.execute(SESSIONS_DDL)
            conn.execute(APPROVALS_DDL)
            conn.execute("CREATE TABLE tool_executions (exec_id TEXT PRIMARY KEY, state TEXT)")
            conn.execute("INSERT INTO schema_migrations VALUES (1, '2026-01-01T00:00:00Z')")
        conn.close()
    elif breaker == "stranger-tables":
        conn = sqlite3.connect(db_path)
        with conn:
            conn.execute("CREATE TABLE not_ours (x INTEGER)")
        conn.close()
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
def test_gt36_broken_ledger_fails_state_and_wrap_without_memory_fallback(
    sandbox: DrongoSandbox, breaker: str, reason: str
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    SQLiteWALStateStore(sandbox.state_dir).close()  # a healthy ledger to damage
    db_path = sandbox.state_dir / "state.db"
    _break(db_path, breaker)
    before = hashlib.sha256(db_path.read_bytes()).hexdigest()

    listed = sandbox.run("state", "list")
    resolve = sandbox.run("state", "resolve", "e1", "--note", "checked")
    wrapped = sandbox.run("wrap", "mock")

    assert listed.code == 5 and reason in listed.err
    assert resolve.code == 5 and reason in resolve.err
    assert wrapped.code == 3, wrapped.out
    assert "state.db" in wrapped.err  # the refusal is about the ledger, plainly said
    assert hashlib.sha256(db_path.read_bytes()).hexdigest() == before  # not a single byte changed

    # Fail-closed means fail: no in-memory substitute served anything.
    assert sandbox.audit_records("SESSION_START") == []
    assert sandbox.audit_records() == []


def test_gt36_a_healthy_ledger_serves_state_and_wrap_normally(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    wrapped = sandbox.run_process("wrap", "mock")  # real subprocess: lock-missing stub with the ledger behind it
    listed = sandbox.run("state", "list")

    assert wrapped.returncode == 0, wrapped.stderr
    assert listed.code == 0, listed.err
    assert "sessions: 1" in listed.out and "state=CLOSED" in listed.out
    assert "execution records: 0" in listed.out
    assert [record["event"] for record in sandbox.audit_records("SESSION_START")] == ["SESSION_START"]
