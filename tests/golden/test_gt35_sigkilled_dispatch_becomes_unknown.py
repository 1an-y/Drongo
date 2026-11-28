"""GT-35: a real SIGKILL turns a stuck DISPATCHED record into UNKNOWN (SPEC-v0.2 §10.2).

A real subprocess opens the authoritative state, registers its session, writes a
`DISPATCHED` record, and is then killed with SIGKILL exactly between the write and any
cleanup. The next `drongo state list` sweeps: the dead session is closed, its dispatch
becomes UNKNOWN, and a dispatch of a living session is not touched.

(In M08 the runtime does not dispatch yet -- the ledger-level subprocess is the faithful
realization; from M10 the same sweep runs behind a killed `drongo wrap`, GT-41 onwards.)
"""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import textwrap
from pathlib import Path

from conftest import DrongoSandbox

from drongo.storage import SQLiteWALStateStore

ARGS_HASH = "sha256:" + "b" * 64

_DISPATCHER = textwrap.dedent(
    """
    import os
    import signal
    import sys
    from pathlib import Path

    from drongo.storage import SQLiteWALStateStore

    store = SQLiteWALStateStore(Path(sys.argv[1]))
    session = store.open_session("mock", profile="default", mode="live")
    store.record_direct_dispatch(
        sys.argv[2],
        session_id=session.session_id,
        server_name="mock",
        tool_name="write_file",
        args_jcs_sha256="sha256:" + "b" * 64,
    )
    print(session.session_id, flush=True)
    os.kill(os.getpid(), signal.SIGKILL)  # die between the ledger write and any cleanup
    """
)


def test_gt35_sigkilled_dispatch_becomes_unknown_and_living_pids_are_left_alone(
    sandbox: DrongoSandbox,
) -> None:
    # A living session of this process keeps its dispatch; the sweep must not touch it.
    store = SQLiteWALStateStore(sandbox.state_dir)
    session = store.open_session("mock", profile="default", mode="live").session_id
    store.record_direct_dispatch("live-1", session_id=session, server_name="mock", tool_name="write_file", args_jcs_sha256=ARGS_HASH)
    store.close()

    victim = subprocess.Popen(
        [sys.executable, "-c", _DISPATCHER, str(sandbox.state_dir), "dead-1"],
        cwd=str(sandbox.root),
        env=sandbox.env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out, err = victim.communicate(timeout=60)
    assert victim.returncode == -signal.SIGKILL, err
    dead_session = out.strip().split()[-1]
    assert not Path(f"/proc/{victim.pid}").exists()  # reaped: the pid is definitively gone

    result = sandbox.run("state", "list")

    assert result.code == 0, result.err
    assert "crash sweep turned 1 dispatched record(s) into UNKNOWN" in result.err
    assert result.out.count("state=DISPATCHED") == 1 and "live-1" in result.out
    assert result.out.count("state=UNKNOWN") == 1 and "dead-1" in result.out
    assert f"state=CLOSED  pid={victim.pid}" in result.out.replace("\n", " ") or (
        f"pid={victim.pid}" in result.out
    )  # the dead session row is closed, not deleted

    store = SQLiteWALStateStore(sandbox.state_dir)
    sessions = {record["session_id"]: record for record in store.list_sessions()}
    records = {record["exec_id"]: record["state"] for record in store.list_executions()}
    assert sessions[dead_session]["fsm_state"] == "CLOSED"  # the sweep completed the session row
    assert sessions[dead_session]["closed_at"] is not None
    assert sessions[session]["fsm_state"] == "STARTING" and sessions[session]["closed_at"] is None
    assert records == {"live-1": "DISPATCHED", "dead-1": "UNKNOWN"}
    store.close()

    as_json = sandbox.run("state", "list", "--json")
    document = json.loads(as_json.out)
    assert sorted(record["state"] for record in document["executions"]) == ["DISPATCHED", "UNKNOWN"]
    assert result.code == 0 and as_json.code == 0
