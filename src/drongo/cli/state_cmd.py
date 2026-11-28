"""`drongo state`: sweep crashed sessions and review the execution ledger (SPEC-v0.2 §6).

`state list` runs the crash sweep first, then shows the sessions and the execution
ledger; `--unknown-only` narrows it to the records a human still has to resolve.
`state resolve <exec_id> --note "..."` is the only way to lift an `UNKNOWN` block: it
records the human's verification note and turns the record into `RESOLVED`.

Exit codes: 0 success, 1 the record does not exist or is not `UNKNOWN`, 3 usage or
configuration errors (a missing or blank `--note`, one longer than the ledger allows),
5 when `state.db` is corrupt, unsupported or unavailable. Nothing here can fall back to
an in-memory store: a broken ledger means every command refuses to work.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from drongo.config import EXIT_CONFLICT, EXIT_MISSING_LOCK, EXIT_OK
from drongo.storage import SQLiteWALStateStore, StateStoreError

#: `resolution_note` cap, as fixed by SPEC-v0.2 §6.4.
MAX_NOTE_LENGTH = 1000


def _unavailable(exc: StateStoreError) -> int:
    print(f"drongo: error: {exc}", file=sys.stderr)
    return EXIT_CONFLICT


def _validate_note(note: str | None) -> str | None:
    """The cleaned note, or None when it is unusable (the caller reports Exit Code 3)."""
    if note is None:
        print("drongo: error: --note is required: record what actually happened.", file=sys.stderr)
        return None
    cleaned = note.strip()
    if not cleaned:
        print("drongo: error: --note is required and must not be blank.", file=sys.stderr)
        return None
    if len(cleaned) > MAX_NOTE_LENGTH:
        print(
            f"drongo: error: --note must be at most {MAX_NOTE_LENGTH} characters.",
            file=sys.stderr,
        )
        return None
    return cleaned


def _print_session(record: dict[str, Any]) -> None:
    print(
        f"  {record['session_id']}  server={record['server_name']}  "
        f"profile={record['profile_name']}  state={record['fsm_state']}  pid={record['pid']}"
    )
    closed = record["closed_at"] or "open"
    print(f"      started={record['started_at']}  heartbeat={record['heartbeat_at']}  closed={closed}")


def _print_execution(record: dict[str, Any]) -> None:
    approval = record["approval_id"] or "-"
    print(
        f"  {record['exec_id']}  server={record['server_name']}  tool={record['tool_name']}  "
        f"state={record['state']}"
    )
    print(
        f"      approval={approval}  args_sha={record['args_jcs_sha256']}  "
        f"dispatched={record['dispatched_at'] or '-'}  finished={record['finished_at'] or '-'}"
    )
    if record["error_code"] is not None:
        print(f"      error_code={record['error_code']}")
    if record["resolution_note"] is not None:
        print(f"      resolution: {record['resolution_note']}")


def _report_sweep(swept: list[str]) -> None:
    if swept:
        print(
            f"drongo state: crash sweep turned {len(swept)} dispatched record(s) into UNKNOWN "
            "(the upstream outcome is unknown; review the external system, then resolve)",
            file=sys.stderr,
        )


def run_state_list(*, state_dir: Path, unknown_only: bool, as_json: bool) -> int:
    """Sweep, then list sessions and execution records (`--json` for scripts)."""
    try:
        store = SQLiteWALStateStore(state_dir)
    except StateStoreError as exc:
        return _unavailable(exc)
    try:
        swept = store.sweep()
        sessions = store.list_sessions()
        executions = store.list_executions(states=("UNKNOWN",) if unknown_only else ())
    except StateStoreError as exc:
        return _unavailable(exc)
    finally:
        store.close()

    _report_sweep(swept)
    if as_json:
        import json

        print(json.dumps({"sessions": sessions, "executions": executions}, indent=2, sort_keys=True))
        return EXIT_OK

    print(f"sessions: {len(sessions)}")
    for record in sessions:
        _print_session(record)
    label = "UNKNOWN execution records" if unknown_only else "execution records"
    print(f"{label}: {len(executions)}")
    for record in executions:
        _print_execution(record)
        if record["state"] == "UNKNOWN":
            print(
                f"      unresolved: review the external system, then run "
                f"drongo state resolve {record['exec_id']} --note \"<what actually happened>\""
            )
    return EXIT_OK


def run_state_resolve(*, state_dir: Path, exec_id: str, note: str | None) -> int:
    """CAS `UNKNOWN -> RESOLVED` with the human's verification note."""
    cleaned = _validate_note(note)
    if cleaned is None:
        return 3
    try:
        store = SQLiteWALStateStore(state_dir)
    except StateStoreError as exc:
        return _unavailable(exc)
    try:
        resolved = store.resolve_execution(exec_id, note=cleaned)
        if not resolved:
            record = store.get_execution(exec_id)
    except StateStoreError as exc:
        return _unavailable(exc)
    finally:
        store.close()

    if resolved:
        print(f"Resolved {exec_id}: the same call may run again, judged as always by policy.")
        return EXIT_OK
    if record is None:
        print(f"drongo: error: no execution record '{exec_id}'.", file=sys.stderr)
    else:
        print(
            f"drongo: error: execution '{exec_id}' is '{record['state']}', not UNKNOWN; "
            "nothing to resolve.",
            file=sys.stderr,
        )
    return EXIT_MISSING_LOCK
