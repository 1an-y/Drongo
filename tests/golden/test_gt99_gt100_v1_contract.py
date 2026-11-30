"""v1.0 upgrade provenance and stable CLI/RPC contracts."""

from __future__ import annotations

import asyncio
from contextlib import closing
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import time

import pytest
import yaml
from conftest import APPROVAL_PROFILES_YAML, MOCK_MCP, error_code, lock_for_wrap, wrapped
from daemon_gt_helpers import free_port, running_daemon, token_of
from remote_mcp_server import CERT_PATH
from test_gt39_list_changed_cancels_approval import _pending_call_and_approval
from test_gt44_concurrent_pipeline import _seed_unknown
from test_gt95_gt96_sse_replay import get_replay
from test_gt97_gt98_v06_release import OAuthReplayServer

from drongo.cli.auth import _oauth_components
from drongo.cli.probe import build_remote_endpoint
from drongo.config import DaemonHttpConfig, load_config
from drongo.storage import SQLiteWALStateStore

LEGACY = Path(__file__).resolve().parents[1] / "fixtures" / "v06"


async def test_gt99_v06_upgrade_preserves_launch_evidence_credentials_and_ledger(sandbox, sandbox_backend):
    home = Path(sandbox.env["HOME"])
    home.mkdir()
    (home / "python").symlink_to(sys.executable)
    shutil.copyfile(MOCK_MCP, home / "mock_mcp.py")
    shutil.copyfile(CERT_PATH, home / CERT_PATH.name)
    for target in (sandbox.config_path, sandbox.lock_path):
        shutil.copyfile(LEGACY / target.name, target)
    sandbox.env.update(GT99_CLIENT="compatibility-fixture-client", DRONGO_OAUTH_STORE_KEY="99" * 32)

    sandbox.state_dir.mkdir(mode=0o700)
    path = sandbox.state_dir / "state.db"
    path.touch(mode=0o600)
    with closing(sqlite3.connect(path)) as db:
        db.executescript((LEGACY / "state.sql").read_text())
        # Restore at age zero so expiry checks run against a live lease and replay window.
        expiry = (datetime.now(UTC) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        db.execute("UPDATE approval_leases SET expires_at = ?", (expiry,))
        db.execute("UPDATE sse_replay SET created_at = ?", (time.time(),))
        db.commit()
        tables = ("schema_migrations", "sessions", "approvals", "approval_leases", "tool_executions", "sse_replay")
        original = {table: db.execute(f"SELECT * FROM {table}").fetchall() for table in tables}

    config = load_config(sandbox.config_path, cwd=sandbox.root, env=sandbox.env)
    assert config.servers["mock"].sandbox.enabled
    assert config.profiles["default"].param_rules[0].operator == "path_under"
    assert config.daemon.http.enabled
    server = config.servers["web"]
    endpoint = build_remote_endpoint(server, env=sandbox.env, cwd=sandbox.root, attach_oauth=False)
    _, store = _oauth_components(server, endpoint, sandbox.env)
    credential_dir = sandbox.state_dir / "oauth"
    credential_dir.mkdir(mode=0o700)
    fixture, = LEGACY.glob("*.hex")
    credential = credential_dir / fixture.stem
    envelope = bytes.fromhex(fixture.read_text())
    credential.touch(mode=0o600)
    credential.write_bytes(envelope)

    # The host-specific executable pin cannot travel with the portable fixture.
    trusted = await sandbox.run_async("trust", "server", "mock")
    assert trusted.code == 0, trusted.err
    verify = await sandbox.run_async("verify", "--offline")
    assert verify.code == 0, (verify.out, verify.err)
    auth = await sandbox.run_async("auth", "status")
    assert auth.code == 0 and "[web] authorized" in auth.out
    assert store.load() == {"access_token": OAuthReplayServer.access, "refresh_token": OAuthReplayServer.refresh,
                            "expires_at": 4102444800}
    for value in (OAuthReplayServer.access, OAuthReplayServer.refresh):
        assert value.encode() not in envelope and value not in auth.out + auth.err

    ledger = await sandbox.run_async("state", "list", "--json")
    assert ledger.code == 0, ledger.err
    [record] = json.loads(ledger.out)["executions"]
    assert (record["exec_id"], record["state"]) == ("compat-call", "COMPLETED")
    leases = await sandbox.run_async("approve", "leases", "--json")
    assert leases.code == 0, leases.err
    [lease] = json.loads(leases.out)
    locked = json.loads(sandbox.lock_path.read_text())["servers"]["web"]
    assert lease["lease_id"] == original["approval_leases"][0][0]
    assert lease["l3_tool_hash"] == locked["l3_tools"]["remote_write"]

    port = await free_port()
    async with running_daemon(sandbox, http=DaemonHttpConfig(enabled=True, bind_port=port)):
        session = original["sessions"][0][0]
        anchor, reply = original["sse_replay"]
        recovered = await get_replay(port, "/mcp/web", token_of(sandbox), session, str(anchor[0]))
        headers, body = recovered.split(b"\r\n\r\n", 1)
        assert headers.startswith(b"HTTP/1.1 200")
        assert body == f"id: {reply[0]}\nevent: message\ndata: ".encode() + reply[4] + b"\n\n"

    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        for table, rows in original.items():
            assert db.execute(f"SELECT * FROM {table}").fetchall() == rows
    for target in (sandbox.config_path, sandbox.lock_path):
        assert target.read_bytes() == (LEGACY / target.name).read_bytes()
    assert credential.read_bytes() == envelope and credential.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(("group", "commands"), [
    ((), "init config import plan trust lock doctor verify tokens policy wrap daemon audit approve sync state auth freeze panic unfreeze"),
    (("trust",), "workspace server"),
    (("daemon",), "start stop status reload"),
    (("approve",), "list allow leases revoke deny watch"),
    (("state",), "list resolve"),
    (("auth",), "login status logout"),
    (("policy",), "test"),
    (("config",), "expand"),
])
def test_gt100_public_command_tree(sandbox, group, commands):
    result = sandbox.run_process(*group, "--help")
    assert result.returncode == 0, result.stderr
    assert re.findall(r"^ {4}(\S+)\s+", result.stdout, re.MULTILINE) == commands.split()


def test_gt100_cli_exits_and_json_envelopes(sandbox):
    sandbox.write_config(sandbox.mock_server_yaml())
    assert sandbox.run_process("verify", "--offline").returncode == 1
    assert sandbox.run_process("lock").returncode == 6
    assert sandbox.run_process("lock", "--trust-new").returncode == 0

    plan = sandbox.run_process("plan", "--json")
    assert plan.returncode == 0, plan.stderr
    report = json.loads(plan.stdout)
    assert set(report) == {"lockfile", "sync", "exit_code"}
    assert report["exit_code"] == plan.returncode
    assert set(report["lockfile"]) == {"lock_present", "servers", "changes", "unverified", "untrusted", "probe_failures"}
    assert set(report["sync"]) == {"journal_error", "clients", "clients_to_change", "conflicts"}
    for group in (("approve", "list"), ("approve", "leases")):
        result = sandbox.run_process(*group, "--json")
        assert result.returncode == 0 and json.loads(result.stdout) == []
    result = sandbox.run_process("state", "list", "--json")
    assert result.returncode == 0 and json.loads(result.stdout) == {"sessions": [], "executions": []}

    sandbox.set_behavior(pages=0)
    assert sandbox.run_process("lock").returncode == 4
    config = sandbox.config_path.read_text()
    data = yaml.safe_load(config)
    data["servers"]["mock"]["env"] = {"GT100_LAUNCH": "changed"}
    sandbox.config_path.write_text(yaml.safe_dump(data))
    assert sandbox.run_process("verify", "--offline").returncode == 2
    sandbox.config_path.write_text(config + "\ninvalid_v1_key: true\n")
    assert sandbox.run_process("verify", "--offline").returncode == 3
    sandbox.config_path.write_text(config)

    db = sandbox.state_dir / "state.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.write_bytes(b"invalid sqlite ledger")
    assert sandbox.run_process("state", "list", "--json").returncode == 5


@pytest.mark.parametrize(("mode", "code"), [("strict", -32002), ("reverify", -32007)])
async def test_gt100_rpc_drift_and_reverify_revoke_pending_approval(sandbox, mode, code):
    sandbox.write_config(sandbox.mock_server_yaml(), profiles_yaml=APPROVAL_PROFILES_YAML,
                         approval_timeout_ms=5000, on_list_changed=mode)
    await lock_for_wrap(sandbox)
    async with wrapped(sandbox) as proxy:
        await proxy.reach_ready()
        call, approval_id = await _pending_call_and_approval(sandbox, proxy)
        sandbox.control("list-changed-1")
        assert error_code(await asyncio.wait_for(call, timeout=10)) == code
        with closing(SQLiteWALStateStore(sandbox.state_dir)) as ledger:
            assert ledger.get_approval(approval_id)["status"] == "CANCELLED"
    assert sandbox.recorded_requests("tools/call") == []


async def test_gt100_rpc_workspace_denial_approval_timeout_and_unknown_gate(sandbox):
    sandbox.write_config(sandbox.mock_server_yaml(), profiles_yaml=APPROVAL_PROFILES_YAML, approval_timeout_ms=300)
    await lock_for_wrap(sandbox)
    workspace = sandbox.root / ".drongo.yaml"
    workspace.write_text('schema_version: "0.1"\nallow: ["*"]\n')
    assert (await sandbox.run_async("wrap", "mock", "--standalone")).code == 3
    workspace.write_text('schema_version: "0.1"\nextra_param_rules:\n'
                         '  - name: workspace_path\n    tool: mock.read_file\n    argument: path\n'
                         '    operator: path_under\n    value: "${WORKSPACE}"\n    on_failure: deny\n')
    # Seed an unresolved dispatch for {} and verify it before adding a rule requiring a path.
    tightened = workspace.read_text()
    workspace.unlink()
    _seed_unknown(sandbox)
    async with wrapped(sandbox) as proxy:
        await proxy.reach_ready()
        unknown = await proxy.call_tool("read_file")
        assert error_code(unknown) == -32010
        assert unknown.error["data"]["reason"] == "EXECUTION_STATE_UNKNOWN"
        timeout = await proxy.call_tool("write_file")
        assert error_code(timeout) == -32006
        assert timeout.error["data"]["reason"] == "APPROVAL_TIMEOUT"
    workspace.write_text(tightened)
    async with wrapped(sandbox) as proxy:
        await proxy.reach_ready()
        assert error_code(await proxy.call_tool("read_file", {"path": "../outside"})) == -32003
        assert (await proxy.call_tool("read_file", {"path": "inside"})).error is None
    assert [row["params"]["arguments"] for row in sandbox.recorded_requests("tools/call")] == [{"path": "inside"}]
