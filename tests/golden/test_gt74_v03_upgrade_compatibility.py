"""GT-74 upgrades an actual v0.3.0 lock and schema-v1 ledger in place."""

import json
import shutil
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from conftest import MOCK_MCP, error_code, wrapped
from daemon_gt_helpers import running_daemon

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "v03"


def _history(database):
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        legacy = db.execute(
            "SELECT * FROM sessions WHERE workspace_path = '/legacy/v03'"
        ).fetchone()
        return (
            db.execute("SELECT * FROM schema_migrations ORDER BY version").fetchall(),
            legacy,
            db.execute("SELECT * FROM approvals WHERE session_id = ?", (legacy[0],)).fetchall(),
            db.execute(
                "SELECT * FROM tool_executions WHERE session_id = ?", (legacy[0],)
            ).fetchall(),
        )


async def test_gt74_migrate_v03_without_relocking(sandbox):
    home = Path(sandbox.env["HOME"])
    home.mkdir()
    (home / "python").symlink_to(sys.executable)
    shutil.copyfile(MOCK_MCP, home / "mock_mcp.py")
    tools = sandbox.set_tools(["read_file", "write_file", "delete_file", "echo_env"])
    (home / "tools.json").write_text(json.dumps(tools))
    sandbox.env["GT74_SECRET"] = "gt74 synthetic fixture secret"
    for path in (sandbox.config_path, sandbox.lock_path):
        shutil.copyfile(_FIXTURE / path.name, path)
    old_files = {path: path.read_bytes() for path in (sandbox.config_path, sandbox.lock_path)}

    sandbox.state_dir.mkdir(mode=0o700)
    database = sandbox.state_dir / "state.db"
    database.touch(mode=0o600)
    with closing(sqlite3.connect(database)) as db:
        db.executescript((_FIXTURE / "state.sql").read_text())
    versions, session, approvals, executions = _history(database)
    assert [row[0] for row in versions] == [1]
    assert session[4] == "CLOSED"
    assert approvals[0][7] == "DENIED"
    assert executions[0][6] == "UNKNOWN"

    trusted = sandbox.run("trust", "server", "mock")
    assert trusted.code == 0, trusted.err
    assert sandbox.lock_json()["servers"]["mock"]["l1_launch_hash"] in trusted.out
    for command in (
        ("verify", "--offline"), ("tokens",), ("state", "list", "--json"),
        ("approve", "list"), ("approve", "leases", "--json"),
    ):
        result = await sandbox.run_async(*command)
        assert result.code == 0, (command, result.err)
        if command[:2] == ("approve", "leases"):
            assert json.loads(result.out) == []

    migrated = _history(database)
    assert migrated[0][:1] == versions
    assert [row[0] for row in migrated[0]] == [1, 2, 3]
    assert migrated[1:] == (session, approvals, [(*row, None) for row in executions])

    async with running_daemon(sandbox), wrapped(sandbox, daemon_mode="require") as proxy:
        assert set(await proxy.reach_ready()) == {"drongo_search_tools", "drongo_describe_tool"}
        blocked = await proxy.call_tool("read_file", {"path": "v03-original.txt"})
        assert error_code(blocked) == -32010
        assert blocked.error["data"]["exec_id"] == executions[0][0]
        assert (await proxy.call_tool("read_file", {"path": "fresh.txt"})).error is None

    reopened = sandbox.run("state", "list", "--json")
    assert reopened.code == 0, reopened.err
    assert _history(database) == migrated
    assert old_files == {path: path.read_bytes() for path in old_files}
    assert database.stat().st_mode & 0o777 == 0o600
