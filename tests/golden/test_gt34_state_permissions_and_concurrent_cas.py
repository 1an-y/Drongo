"""GT-34: private permissions and concurrent CAS with zero double winners (SPEC-v0.2 §10.2).

A database created under a permissive umask lands with directory 0700 and database plus
WAL sidecars 0600. Two real processes CAS-deciding the same PENDING approval race through
WAL: exactly one decision takes effect, the other sees `PENDING` gone, and neither fails
with a lock error. (M08 verifies this at the storage layer; from M09 the same CAS is what
`drongo approve allow` does, re-verified there as GT-38.)
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

from conftest import DrongoSandbox
from drongo.storage import SQLiteWALStateStore

NOW = "2026-06-01T12:00:00.000000Z"
FUTURE = "2099-06-01T12:00:00.000000Z"
L3_HASH = "sha256:" + "a" * 64
ARGS_HASH = "sha256:" + "b" * 64

_DECIDER = textwrap.dedent(
    """
    import sys
    from pathlib import Path

    from drongo.storage import SQLiteWALStateStore

    state_dir = Path(sys.argv[1])
    approval_id = sys.argv[2]
    store = SQLiteWALStateStore(state_dir)
    try:
        won = store.decide_approval(approval_id, status="APPROVED", decided_by="cli")
    finally:
        store.close()
    print("WON" if won else "LOST")
    """
)


def test_gt34_permissions_and_concurrent_cas_zero_double_winners(
    sandbox: DrongoSandbox, monkeypatch
) -> None:
    ambient = os.umask(0o022)  # permissive on purpose: the store must not inherit it
    try:
        store = SQLiteWALStateStore(sandbox.state_dir)
    finally:
        os.umask(ambient)

    session = store.open_session("mock", profile="default", mode="live").session_id
    store.record_approval(
        "a1",
        session_id=session,
        server_name="mock",
        tool_name="write_file",
        l3_tool_hash=L3_HASH,
        args_jcs_sha256=ARGS_HASH,
        args_preview_redacted='{"path": "[REDACTED]"}',
        created_at=NOW,
        expires_at=FUTURE,
    )
    state_dir = sandbox.state_dir

    # The parent keeps its connection open, so the WAL sidecars exist to be inspected.
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((state_dir / "state.db").stat().st_mode) == 0o600
    for suffix in ("-wal", "-shm"):
        assert (state_dir / f"state.db{suffix}").exists()
        assert stat.S_IMODE((state_dir / f"state.db{suffix}").stat().st_mode) == 0o600

    decider = textwrap.dedent(_DECIDER)
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", decider, str(state_dir), "a1"],
            cwd=str(sandbox.root),
            env=sandbox.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(2)
    ]
    verdicts = []
    for process in processes:
        out, err = process.communicate(timeout=60)
        assert process.returncode == 0, err  # zero lock failures of any kind
        verdicts.append(out.strip())
    store.close()

    assert sorted(verdicts) == ["LOST", "WON"]  # exactly one winner, no double decision

    reopened = SQLiteWALStateStore(state_dir)
    decided = reopened.get_approval("a1")
    pending = reopened.list_approvals(statuses=("PENDING",))
    reopened.close()
    assert decided["status"] == "APPROVED"
    assert decided["decided_by"] == "cli" and decided["decided_at"] is not None
    assert pending == []  # the decision landed exactly once


def test_gt34_cli_level_concurrent_allow_has_exactly_one_winner(sandbox: DrongoSandbox) -> None:
    """The same race through the `drongo approve allow` CLI (SPEC-v0.2 §2, GT-34 follow-up
    agreed at the M08 review): two real processes decide the same PENDING slot."""
    store = SQLiteWALStateStore(sandbox.state_dir)
    session = store.open_session("mock", profile="default", mode="live").session_id
    store.record_approval(
        "a1",
        session_id=session,
        server_name="mock",
        tool_name="write_file",
        l3_tool_hash="sha256:" + "a" * 64,
        args_jcs_sha256="sha256:" + "b" * 64,
        args_preview_redacted="{}",
        created_at="2026-06-01T12:00:00.000000Z",
        expires_at="2099-06-01T12:00:00.000000Z",
    )
    store.close()

    processes = [
        subprocess.Popen(
            [sys.executable, "-c", "from drongo.cli.main import main\nmain()",
             "approve", "allow", "a1", "--reason", "checked"],
            cwd=str(sandbox.root),
            env=sandbox.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(2)
    ]
    outcomes = []
    for process in processes:
        _out, err = process.communicate(timeout=60)
        outcomes.append((process.returncode, err))
    assert sorted(code for code, _ in outcomes) == [0, 1]  # exactly one decision took effect
    winner_err = next(err for code, err in outcomes if code == 0)
    loser_err = next(err for code, err in outcomes if code == 1)
    assert winner_err == "" and "did not take effect" in loser_err

    reopened = SQLiteWALStateStore(sandbox.state_dir)
    record = reopened.get_approval("a1")
    pending = reopened.list_approvals(statuses=("PENDING",))
    reopened.close()
    assert record["status"] == "APPROVED" and record["decision_reason"] == "checked"
    assert pending == []
