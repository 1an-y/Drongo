"""Unit tests for `drongo state`: the crash-sweep listing and the resolve command (SPEC-v0.2 §2, §6)."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest
from conftest import DrongoSandbox

from drongo.storage import SQLiteWALStateStore, StateStoreError

NOW = "2026-06-01T12:00:00.000000Z"
ARGS_HASH = "sha256:" + "b" * 64


def _dispatch_then_kill(sandbox: DrongoSandbox, exec_id: str) -> None:
    """A session and a dispatched record whose owning process is already gone."""
    doomed = SQLiteWALStateStore(sandbox.state_dir, pid=424242)
    session = doomed.open_session("mock", profile="default", mode="live").session_id
    doomed.record_direct_dispatch(exec_id, session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    doomed.close()


def _break_db(sandbox: DrongoSandbox, mode: str) -> None:
    db_path = sandbox.state_dir / "state.db"
    if mode == "junk":
        db_path.write_bytes(b"junk" * 64)
    elif mode == "version-99":
        conn = sqlite3.connect(db_path)
        with conn:
            conn.execute("INSERT INTO schema_migrations VALUES (99, '2026-01-01T00:00:00Z')")
        conn.close()


# -- state list -------------------------------------------------------------------------


def test_state_list_sweeps_then_reports_sessions_and_executions(sandbox: DrongoSandbox) -> None:
    live = SQLiteWALStateStore(sandbox.state_dir)
    session = live.open_session("mock", profile="default", mode="live").session_id
    live.record_direct_dispatch("live-1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    _dispatch_then_kill(sandbox, "dead-1")
    live.close()

    result = sandbox.run("state", "list")

    assert result.code == 0, result.err
    assert "crash sweep turned 1 dispatched record(s) into UNKNOWN" in result.err
    assert "sessions: 2" in result.out and "execution records: 2" in result.out
    assert "dead-1" in result.out and "state=UNKNOWN" in result.out
    assert "live-1" in result.out and "state=DISPATCHED" in result.out
    assert "live" in result.out and "state=STARTING" in result.out
    assert 'drongo state resolve dead-1 --note "<what actually happened>"' in result.out
    assert sandbox.journal_states() == []  # untouched neighbour state files


def test_state_list_unknown_only_and_json(sandbox: DrongoSandbox) -> None:
    _dispatch_then_kill(sandbox, "dead-1")
    live = SQLiteWALStateStore(sandbox.state_dir)
    session = live.open_session("mock", profile="default", mode="live").session_id
    live.record_direct_dispatch("live-1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    live.close()

    filtered = sandbox.run("state", "list", "--unknown-only")
    as_json = sandbox.run("state", "list", "--json")

    assert filtered.code == 0 and "UNKNOWN execution records: 1" in filtered.out
    assert "dead-1" in filtered.out and "live-1" not in filtered.out

    document = json.loads(as_json.out)
    assert document["executions"][0]["exec_id"] == "dead-1"
    assert document["executions"][0]["state"] == "UNKNOWN"
    assert [record["fsm_state"] for record in document["sessions"]] == ["CLOSED", "STARTING"]
    assert as_json.code == 0


def test_state_list_on_an_untouched_state_directory_creates_it(sandbox: DrongoSandbox) -> None:
    assert not sandbox.state_dir.exists()

    result = sandbox.run("state", "list")

    assert result.code == 0 and "sessions: 0" in result.out and "execution records: 0" in result.out
    assert os.stat(sandbox.state_dir).st_mode & 0o777 == 0o700
    assert (sandbox.state_dir / "state.db").exists()


@pytest.mark.parametrize("mode, message", [("junk", "not a usable state database"), ("version-99", "newer Drongo")])
def test_state_list_refuses_a_broken_ledger_with_5(sandbox: DrongoSandbox, mode: str, message: str) -> None:
    SQLiteWALStateStore(sandbox.state_dir).close()
    _break_db(sandbox, mode)
    before = (sandbox.state_dir / "state.db").read_bytes()

    result = sandbox.run("state", "list")

    assert result.code == 5, result.out
    assert message in result.err and "state.db" in result.err
    assert (sandbox.state_dir / "state.db").read_bytes() == before  # refused, not repaired


def test_state_sweep_reports_the_exec_id_it_marked(sandbox: DrongoSandbox) -> None:
    _dispatch_then_kill(sandbox, "dead-1")

    result = sandbox.run("state", "list", "--json")

    assert result.code == 0
    document = json.loads(result.out)
    assert document["executions"][0]["state"] == "UNKNOWN"


# -- state resolve ------------------------------------------------------------------------


def test_state_resolve_moves_unknown_to_resolved_and_unblocks(sandbox: DrongoSandbox) -> None:
    _dispatch_then_kill(sandbox, "dead-1")
    sandbox.run("state", "list")  # the sweep happens here

    resolved = sandbox.run("state", "resolve", "dead-1", "--note", "the file was never written")
    again = sandbox.run("state", "resolve", "dead-1", "--note", "second time")

    assert resolved.code == 0, resolved.err
    assert "the same call may run again" in resolved.out
    assert again.code == 1 and "is 'RESOLVED', not UNKNOWN" in again.err

    store = SQLiteWALStateStore(sandbox.state_dir)
    record = store.get_execution("dead-1")
    store.close()
    assert (record["state"], record["resolution_note"]) == ("RESOLVED", "the file was never written")
    assert record["finished_at"] is not None  # the resolution closes the record


def test_state_resolve_names_its_refusals(sandbox: DrongoSandbox) -> None:
    store = SQLiteWALStateStore(sandbox.state_dir)
    session = store.open_session("mock", profile="default", mode="live").session_id
    store.record_direct_dispatch("live-1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    store.close()

    missing = sandbox.run("state", "resolve", "no-such", "--note", "checked")
    wrong_state = sandbox.run("state", "resolve", "live-1", "--note", "checked")
    blank = sandbox.run("state", "resolve", "live-1", "--note", "   ")
    toolong = sandbox.run("state", "resolve", "live-1", "--note", "x" * 1001)
    without_note = sandbox.run("state", "resolve", "live-1")

    assert missing.code == 1 and "no execution record 'no-such'" in missing.err
    assert wrong_state.code == 1 and "is 'DISPATCHED', not UNKNOWN" in wrong_state.err
    assert blank.code == 3 and "--note is required" in blank.err
    assert toolong.code == 3 and "at most 1000 characters" in toolong.err
    assert without_note.code != 0  # argparse refuses a missing required option

    store = SQLiteWALStateStore(sandbox.state_dir)
    assert store.get_execution("live-1")["state"] == "DISPATCHED"  # nothing moved
    store.close()


@pytest.mark.parametrize("mode, message", [("junk", "not a usable state database"), ("version-99", "newer Drongo")])
def test_state_resolve_refuses_a_broken_ledger_with_5(sandbox: DrongoSandbox, mode: str, message: str) -> None:
    SQLiteWALStateStore(sandbox.state_dir).close()
    _break_db(sandbox, mode)

    result = sandbox.run("state", "resolve", "dead-1", "--note", "checked")

    assert result.code == 5 and message in result.err


def test_state_notes_travel_through_the_ledger_verbatim(sandbox: DrongoSandbox) -> None:
    _dispatch_then_kill(sandbox, "dead-1")
    sandbox.run("state", "list")

    note = "checked: upstream never ran; branch 'main' untouched"
    assert sandbox.run("state", "resolve", "dead-1", "--note", note).code == 0

    store = SQLiteWALStateStore(sandbox.state_dir)
    assert store.get_execution("dead-1")["resolution_note"] == note
    store.close()


def test_the_state_store_error_carries_exit_codes_through_the_cli(sandbox: DrongoSandbox, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(state_dir: Path) -> SQLiteWALStateStore:
        raise StateStoreError("state.db is unavailable")

    monkeypatch.setattr(
        "drongo.cli.state_cmd.SQLiteWALStateStore", lambda state_dir, **kwargs: broken(state_dir)
    )

    listed = sandbox.run("state", "list")
    resolved = sandbox.run("state", "resolve", "e1", "--note", "checked")

    assert listed.code == 5 and resolved.code == 5
