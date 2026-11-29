"""Release acceptance for upgrades, workspace boundaries and crash recovery."""

from __future__ import annotations

import asyncio
import errno
import json
import shutil
import sqlite3
import sys
from collections import Counter
from contextlib import AsyncExitStack, closing
from pathlib import Path

import yaml
from conftest import MOCK_MCP, error_code, lock_for_wrap, wait_until, wrapped
from daemon_gt_helpers import running_daemon

from drongo.storage import SQLiteWALStateStore

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


async def test_gt87_reuse_v04_config_lock_ledger_and_existing_lease(sandbox):
    legacy = FIXTURES / "v04"
    home = Path(sandbox.env["HOME"])
    home.mkdir()
    (home / "python").symlink_to(sys.executable)
    shutil.copyfile(MOCK_MCP, home / "mock_mcp.py")
    for target in (sandbox.config_path, sandbox.lock_path):
        shutil.copyfile(legacy / target.name, target)
    (sandbox.root / ".drongo.yaml").write_text(
        'schema_version: "0.1"\nextra_require_approval: ["mock.read_file"]\n'
    )
    sandbox.state_dir.mkdir(mode=0o700)
    db_path = sandbox.state_dir / "state.db"
    db_path.touch(mode=0o600)
    with closing(sqlite3.connect(db_path)) as db:
        db.executescript((legacy / "state.sql").read_text())
        db.execute("UPDATE approval_leases SET workspace_path = ?", (str(sandbox.root.resolve()),))
        db.commit()

    tables = ("schema_migrations", "sessions", "approvals", "tool_executions", "approval_leases")
    with closing(sqlite3.connect(db_path)) as db:
        legacy_rows = {table: db.execute(f"SELECT * FROM {table}").fetchall() for table in tables}
    [lease] = legacy_rows["approval_leases"]
    [unknown] = legacy_rows["tool_executions"]
    assert [row[0] for row in legacy_rows["schema_migrations"]] == [1, 2]
    assert unknown[6] == "UNKNOWN"
    for command in (("trust", "server", "mock"), ("verify", "--offline"), ("tokens",),
                    ("state", "list"), ("approve", "leases")):
        result = await sandbox.run_async(*command)
        assert result.code == 0, (command, result.out, result.err)

    async with running_daemon(sandbox), wrapped(sandbox, daemon_mode="require") as client:
        assert await client.reach_ready() == ["read_file"]
        assert error_code(await client.call_tool("read_file", {"path": "../outside"})) == -32003
        blocked = await client.call_tool("read_file", {"path": "legacy-unknown.txt"})
        assert error_code(blocked) == -32010
        assert blocked.error["data"]["exec_id"] == unknown[0]
        assert (await client.call_tool("read_file", {"path": "new.txt"})).error is None

    with closing(sqlite3.connect(db_path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        for table, rows in legacy_rows.items():
            assert all(row in db.execute(f"SELECT * FROM {table}").fetchall() for row in rows)
        assert db.execute("SELECT state FROM tool_executions WHERE lease_id = ?", (lease[0],)).fetchall() == [
            ("COMPLETED",),
        ]
    for target in (sandbox.config_path, sandbox.lock_path):
        assert target.read_bytes() == (legacy / target.name).read_bytes()


def configure_filesystem(sandbox, *, enabled=True):
    common = sandbox.root / "common"
    common.mkdir(exist_ok=True)
    script = common / "server.py"
    shutil.copyfile(FIXTURES / "sandbox_mcp.py", script)
    sandbox.write_config(sandbox.mock_server_yaml(raw_args=[str(script)]))
    config = yaml.safe_load(sandbox.config_path.read_text())
    server = config["servers"]["mock"]
    server["isolation"] = "per-workspace"
    if enabled:
        server["sandbox"] = {
            "enabled": True, "ro_paths": [str(common.resolve())], "rw_paths": ["${WORKSPACE}"],
        }
    config["profiles"] = {"default": {
        "servers": ["mock"], "allow": ["mock.access_file"], "deny": [],
    }}
    sandbox.config_path.write_text(json.dumps(config))
    return config


async def test_gt88_concurrent_workspace_pools_have_independent_filesystem_views(
    sandbox, sandbox_backend, monkeypatch,
):
    configure_filesystem(sandbox)
    workspaces = [sandbox.root / f"workspace-{index}" for index in range(4)]
    for workspace in workspaces:
        workspace.mkdir()
        (workspace / "data").write_text(workspace.name)
    monkeypatch.chdir(workspaces[0])
    await lock_for_wrap(sandbox)

    async with running_daemon(sandbox) as daemon, AsyncExitStack() as stack:
        clients = []
        for workspace in workspaces:
            for _ in range(3):
                client = await stack.enter_async_context(wrapped(sandbox, daemon_mode="require", cwd=workspace))
                clients.append((client, workspace))
        assert await asyncio.gather(*(client.reach_ready() for client, _ in clients)) == [["access_file"]] * 12
        entries = daemon.pool.entries()
        assert Counter(entry.identity.workspace_path for entry in entries) == dict.fromkeys(
            (str(path.resolve()) for path in workspaces), 1,
        )
        assert all(entry.attachments == 3 for entry in entries)

        async def check_view(client, workspace, index):
            neighbor = workspaces[(workspaces.index(workspace) + 1) % len(workspaces)]
            own = await client.call_tool("access_file", {"path": "data"})
            assert own.result == {"value": workspace.name, "cwd": str(workspace.resolve())}
            output = await client.call_tool("access_file", {"path": f"result-{index}", "write": workspace.name})
            assert output.result["value"] == workspace.name
            for write in ({}, {"write": "unexpected"}):
                refused = await client.call_tool("access_file", {"path": str(neighbor / "data"), **write})
                assert refused.result["errno"] in {errno.EACCES, errno.ENOENT, errno.EPERM}

        await asyncio.gather(*(check_view(client, workspace, index) for index, (client, workspace) in enumerate(clients)))
    for workspace in workspaces:
        assert (workspace / "data").read_text() == workspace.name
        assert [path.read_text() for path in workspace.glob("result-*")] == [workspace.name] * 3


async def test_gt89_lexical_policy_allows_alias_but_sandbox_blocks_target(
    sandbox, sandbox_backend, monkeypatch,
):
    workspace = sandbox.root / "workspace"
    workspace.mkdir()
    common = sandbox.root / "common"
    common.mkdir()
    outside = common / "outside"
    outside.write_text("synthetic outside content")
    (workspace / "alias").symlink_to(outside)
    (workspace / "inside").write_text("inside")
    monkeypatch.chdir(workspace)
    for enabled in (False, True):
        config = configure_filesystem(sandbox, enabled=enabled)
        if enabled:
            config["servers"]["mock"]["sandbox"]["deny_paths"] = [str(outside.resolve())]
        config["profiles"]["default"]["param_rules"] = [{
            "name": "workspace_paths", "tool": "mock.access_file", "argument": "path",
            "operator": "path_under", "value": "${WORKSPACE}", "on_failure": "deny",
        }]
        sandbox.config_path.write_text(json.dumps(config))
        await lock_for_wrap(sandbox)
        async with wrapped(sandbox, daemon_mode="standalone", cwd=workspace) as client:
            assert await client.reach_ready() == ["access_file"]
            assert error_code(await client.call_tool("access_file", {"path": "../common/outside"})) == -32003
            assert (await client.call_tool("access_file", {"path": "inside"})).result["value"] == "inside"
            result = await client.call_tool("access_file", {"path": "alias"})
            assert result.error is None
            if enabled:
                assert result.result["errno"] in {errno.EACCES, errno.ENOENT, errno.EPERM}
                write = await client.call_tool("access_file", {"path": "alias", "write": "unexpected"})
                assert write.result["errno"] in {errno.EACCES, errno.ENOENT, errno.EPERM, errno.EROFS}
            else:
                assert result.result["value"] == "synthetic outside content"
    assert outside.read_text() == "synthetic outside content"


async def test_gt90_sandbox_crash_blocks_replay_until_operator_resolves(
    sandbox, sandbox_backend, monkeypatch,
):
    configure_filesystem(sandbox)
    workspace = sandbox.root / "workspace"
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    await lock_for_wrap(sandbox)
    (workspace / "crash-once").touch()
    args = {"path": "effect", "write": "verified result"}
    async with running_daemon(sandbox) as daemon:
        async with wrapped(sandbox, daemon_mode="require", cwd=workspace) as client:
            assert await client.reach_ready() == ["access_file"]
            call = asyncio.create_task(client.call_tool("access_file", args))
            try:
                await wait_until(lambda: not daemon.pool.entries(), what="crashed sandbox eviction")
            finally:
                call.cancel()
                await asyncio.gather(call, return_exceptions=True)
        assert not (workspace / "crash-once").exists()
        async with wrapped(sandbox, daemon_mode="require", cwd=workspace) as client:
            assert await client.reach_ready() == ["access_file"]
            for _ in range(2):
                blocked = await client.call_tool("access_file", args)
                assert error_code(blocked) == -32010
            assert not (workspace / "effect").exists()
            exec_id = blocked.error["data"]["exec_id"]
            result = await sandbox.run_async("state", "resolve", exec_id, "--note", "Checked fixture side effects")
            assert result.code == 0, result.err
            assert (await client.call_tool("access_file", args)).result["value"] == "verified result"
    with closing(SQLiteWALStateStore(sandbox.state_dir)) as store:
        assert store.get_execution(exec_id)["state"] == "RESOLVED"
        assert len(store.list_executions(states=("COMPLETED",))) == 1
