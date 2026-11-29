"""GT-60 runs v0.3 against lock and SQLite data produced by the v0.2.0 tag."""

import asyncio
import json
import shutil
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from conftest import MOCK_MCP, DrongoSandbox, error_code, wait_until, wrapped

from drongo.storage import SQLiteWALStateStore

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "v02"
_SECRET = "gt60 legacy fixture secret"


def _snapshot_history(database: Path) -> dict:
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        return {
            "schema": db.execute(
                "SELECT type, name, sql FROM sqlite_master ORDER BY name"
            ).fetchall(),
            "migrations": db.execute(
                "SELECT * FROM schema_migrations ORDER BY version"
            ).fetchall(),
            "session": db.execute(
                "SELECT * FROM sessions WHERE workspace_path = '/legacy/workspace'"
            ).fetchone(),
            "approval": db.execute(
                "SELECT * FROM approvals WHERE approval_id = 'legacy-approval'"
            ).fetchone(),
            "execution": db.execute(
                "SELECT * FROM tool_executions WHERE exec_id = 'legacy-unknown'"
            ).fetchone(),
        }


async def test_gt60_v02_upgrade(sandbox: DrongoSandbox, spawn_log: list) -> None:
    home = Path(sandbox.env["HOME"])
    home.mkdir()
    (home / "python").symlink_to(sys.executable)
    shutil.copyfile(MOCK_MCP, home / "mock_mcp.py")
    tools = sandbox.set_tools(["read_file", "write_file", "delete_file", "echo_env"])
    (home / "tools.json").write_text(json.dumps(tools), encoding="utf-8")
    sandbox.env["GT60_SECRET"] = _SECRET
    workspace = sandbox.root / ".drongo.yaml"
    workspace.write_text(
        'schema_version: "0.1"\nprofile: default\nextra_deny: ["mock.read_hidden"]\n'
    )
    shutil.copyfile(_FIXTURES / "drongo.yaml", sandbox.config_path)
    shutil.copyfile(_FIXTURES / "drongo.lock", sandbox.lock_path)
    sandbox.state_dir.mkdir(mode=0o700)
    database = sandbox.state_dir / "state.db"
    database.touch(mode=0o600)
    with closing(sqlite3.connect(database)) as db:
        db.executescript((_FIXTURES / "state.sql").read_text(encoding="utf-8"))
    history_before = _snapshot_history(database)
    assert (
        history_before["session"]
        and history_before["approval"]
        and history_before["execution"]
    )

    # Executable pins are machine-local, while the original v0.2 lock is portable.
    legacy_hash = sandbox.lock_json()["servers"]["mock"]["l1_launch_hash"]
    trusted = sandbox.run("trust", "server", "mock")
    assert trusted.code == 0 and legacy_hash in trusted.out
    (home / "config.toml").write_text('# retained user settings\nmodel = "fixture"\n')
    seeded = sandbox.run("sync", "--client", "codex")
    assert seeded.code == 0, seeded.err
    preserved = [
        workspace,
        sandbox.config_path,
        sandbox.lock_path,
        home / "config.toml",
        sandbox.state_dir / "sync-state.json",
        sandbox.state_dir / "sync-journal.json",
    ]
    files_before = {path: path.read_bytes() for path in preserved}

    for command in (
        ("verify", "--offline"),
        ("tokens",),
        ("plan",),
        ("sync", "--dry-run"),
        ("state", "list", "--json"),
        ("approve", "list"),
    ):
        result = await sandbox.run_async(*command)
        assert result.code == 0, (command, result.out, result.err)
        assert not result.err, (command, result.err)
        if command[0] == "state":
            state = json.loads(result.out)
            assert state["sessions"][0]["fsm_state"] == "CLOSED"
            assert state["executions"][0]["exec_id"] == "legacy-unknown"
            assert state["executions"][0]["state"] == "UNKNOWN"

    migrated = _snapshot_history(database)
    assert migrated["migrations"][:1] == history_before["migrations"]
    assert [row[0] for row in migrated["migrations"]] == [1, 2, 3]
    schema_after = {name: (kind, sql) for kind, name, sql in migrated["schema"]}
    for kind, name, sql in history_before["schema"]:
        if name == "tool_executions":
            original, ending = sql.rsplit(")", 1)
            sql = original + ", lease_id TEXT REFERENCES approval_leases(lease_id))" + ending
        assert schema_after[name] == (kind, sql)
    for record in ("session", "approval"):
        assert migrated[record] == history_before[record]
    assert migrated["execution"] == (*history_before["execution"], None)
    baseline = len(spawn_log)
    async with wrapped(sandbox) as proxy:
        assert set(await proxy.reach_ready()) == {"echo_env", "read_file", "write_file"}
        assert (
            len(spawn_log) == baseline + 1
            and str(home / "mock_mcp.py") in spawn_log[-1].argv
        )
        assert error_code(await proxy.call_tool("delete_file")) == -32003
        blocked = await proxy.call_tool("read_file", {"path": "legacy.txt"})
        assert (
            error_code(blocked) == -32010
            and blocked.error["data"]["exec_id"] == "legacy-unknown"
        )
        assert (await proxy.call_tool("read_file", {"path": "new.txt"})).error is None
        echoed = await proxy.call_tool("echo_env")
        assert "[REDACTED:SECRET:LEGACY_SECRET]" in repr(echoed.result)
        assert _SECRET not in repr(echoed.result)

        store = SQLiteWALStateStore(sandbox.state_dir)
        write = asyncio.create_task(
            proxy.call_tool("write_file", {"path": "approved.txt"})
        )
        try:
            await wait_until(lambda: store.list_approvals(statuses=("PENDING",)))
            [approval] = store.list_approvals(statuses=("PENDING",))
            assert approval["session_id"] == proxy.session.session_id
            assert not write.done()
            allowed = await sandbox.run_async(
                "approve", "allow", approval["approval_id"], "--reason", "fixture"
            )
            assert allowed.code == 0, allowed.err
            assert (await write).error is None
            assert store.get_approval(approval["approval_id"])["status"] == "CONSUMED"
        finally:
            write.cancel()
            await asyncio.gather(write, return_exceptions=True)
            store.close()

    assert proxy.exit_code == 0
    recorded = [
        (entry["params"]["name"], entry["params"].get("arguments", {}))
        for line in (home / "record.jsonl").read_text().splitlines()
        if (row := json.loads(line))["event"] == "request"
        and (entry := row["message"])["method"] == "tools/call"
    ]
    assert recorded == [
        ("read_file", {"path": "new.txt"}),
        ("echo_env", {}),
        ("write_file", {"path": "approved.txt"}),
    ]
    assert files_before == {path: path.read_bytes() for path in preserved}
    assert _snapshot_history(database) == migrated
    assert database.stat().st_mode & 0o777 == 0o600
    assert all(
        not (sandbox.state_dir / f"drongod.{suffix}").exists()
        for suffix in ("sock", "token", "pid")
    )
