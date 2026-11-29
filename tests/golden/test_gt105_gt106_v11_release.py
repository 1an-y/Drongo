"""Native sandbox interruption and an authentic v1.0.0 upgrade snapshot."""

import json
import shutil
import sqlite3
import sys
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from conftest import MOCK_MCP, lock_for_wrap, wait_until
from daemon_gt_helpers import free_port, running_daemon, token_of
from test_gt84_gt86_sandbox_runtime import configure, descendants, pid_exists
from test_gt95_gt96_sse_replay import get_replay
from test_gt103_gt104_emergency import check_interruption, emergency

from drongo.config import DaemonHttpConfig


async def test_gt105_native_sandbox_panic_with_lease_audit_and_recovery(
    sandbox, sandbox_backend, spawn_log,
):
    config = configure(sandbox)
    config["profiles"]["default"].update(allow=[], require_approval=["mock.write_file"])
    sandbox.set_tools(["write_file"])
    sandbox.config_path.write_text(json.dumps(config))
    await lock_for_wrap(sandbox)

    def capture_process_tree():
        executable = str(sandbox.root / "mock_mcp.py")
        launches = [spawn for spawn in spawn_log if executable in spawn.argv and pid_exists(spawn.pid)]
        [launch] = launches
        pids = {launch.pid, *descendants(launch.pid)}
        assert len(pids) > 1

        async def check_reaped():
            await wait_until(lambda: not any(map(pid_exists, pids)), what="panic process tree reclamation")

        return check_reaped

    await check_interruption(
        sandbox, operation=("panic",), tool="write_file", lease=True,
        capture_process_tree=capture_process_tree,
    )


async def test_gt106_v10_snapshot_keeps_lock_history_and_replay(sandbox):
    legacy = Path(__file__).resolve().parents[1] / "fixtures" / "v10"
    for target in (sandbox.config_path, sandbox.lock_path):
        shutil.copyfile(legacy / target.name, target)
    home = Path(sandbox.env["HOME"])
    home.mkdir()
    (home / "python").symlink_to(sys.executable)
    shutil.copyfile(MOCK_MCP, home / MOCK_MCP.name)
    sandbox.state_dir.mkdir(mode=0o700)
    path = sandbox.state_dir / "state.db"
    path.touch(mode=0o600)
    with closing(sqlite3.connect(path)) as db:
        db.executescript((legacy / "state.sql").read_text())
        expiry = (datetime.now(UTC) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        db.execute("UPDATE approval_leases SET expires_at = ?", (expiry,))
        db.execute("UPDATE sse_replay SET created_at = ?", (time.time(),))
        db.execute("UPDATE tool_executions SET finished_at = ?", (expiry,))
        db.commit()
        tables = ("schema_migrations", "sessions", "approvals", "approval_leases", "tool_executions", "sse_replay")
        original = {table: db.execute(f"SELECT * FROM {table}").fetchall() for table in tables}

    for command in (("trust", "server", "mock"), ("verify", "--offline")):
        result = await sandbox.run_async(*command)
        assert result.code == 0, (result.out, result.err)
    assert "verify: PASSED" in result.out

    port = await free_port()
    async with running_daemon(sandbox, http=DaemonHttpConfig(enabled=True, bind_port=port)):
        anchor, reply = original["sse_replay"]
        raw = await get_replay(port, "/mcp/mock", token_of(sandbox), anchor[1], str(anchor[0]))
        headers, body = raw.split(b"\r\n\r\n", 1)
        assert headers.startswith(b"HTTP/1.1 200")
        assert body == f"id: {reply[0]}\nevent: message\ndata: ".encode() + reply[4] + b"\n\n"
        assert (await sandbox.run_async("audit", "stats", "--json")).code == 0
        with closing(sqlite3.connect(path)) as db:
            assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []
            for table, rows in original.items():
                assert db.execute(f"SELECT * FROM {table}").fetchall() == rows
        assert (await emergency(sandbox, "freeze"))["revoked_leases"] == 1
        assert (await emergency(sandbox, "panic"))["frozen"] is True
        assert (await emergency(sandbox, "unfreeze", "--reason", "reviewed"))["frozen"] is False

    for target in (sandbox.config_path, sandbox.lock_path):
        assert target.read_bytes() == (legacy / target.name).read_bytes()
