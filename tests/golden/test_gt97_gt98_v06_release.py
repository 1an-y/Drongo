"""Release acceptance across OAuth, SSE, governance and a v0.5 state migration."""

import asyncio
import base64
import json
import shutil
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import parse_qs

import yaml
from conftest import MOCK_MCP, wait_until
from daemon_gt_helpers import free_port, http_post, running_daemon, token_of
from remote_gt_helpers import remote_server_yaml
from remote_mcp_server import Behavior, RemoteMcpTestServer, _write_response
from test_gt87_gt90_sandbox_release import configure_filesystem
from test_gt95_gt96_sse_replay import get_replay
from test_m15_downstream_http import initialize, request

from drongo.config import DaemonHttpConfig, load_config
from drongo.cli.auth import _oauth_components
from drongo.cli.probe import build_remote_endpoint
from drongo.storage import SQLiteWALStateStore


class OAuthReplayServer(RemoteMcpTestServer):
    access = "integration-access-credential-97"
    refresh = "integration-refresh-credential-97"

    def __init__(self):
        super().__init__(tls=True, tools=["remote_write"], behavior=Behavior(allow_get_channel=False))
        self.refreshes = 0
        self.writes = []
        self.replays = {}
        self.resumed = []

    async def _route(self, req, reader, writer):
        target = req["target"]
        if target == "/.well-known/oauth-authorization-server":
            metadata = {"issuer": self.base_url, "authorization_endpoint": self.base_url + "/authorize",
                        "token_endpoint": self.base_url + "/token", "code_challenge_methods_supported": ["S256"]}
            _write_response(writer, 200, {"Content-Type": "application/json"}, json.dumps(metadata).encode())
            return False
        if target == "/token":
            form = parse_qs(req["body"].decode())
            assert form == {"grant_type": ["refresh_token"], "refresh_token": [self.refresh],
                            "client_id": ["gt97-client"], "resource": [self.base_url + "/mcp"]}
            self.refreshes += 1
            response = {"access_token": self.access, "refresh_token": self.refresh,
                        "expires_in": 600, "token_type": "Bearer", "scope": "mcp"}
            _write_response(writer, 200, {"Content-Type": "application/json"}, json.dumps(response).encode())
            return False
        auth = req["headers"].get("authorization")
        if auth != "Bearer " + self.access:
            _write_response(writer, 401, {}, b"")
            return False
        cursor = req["headers"].get("last-event-id")
        if cursor:
            current = req["headers"].get("mcp-session-id")
            self.resumed.append((current, cursor))
            event = self.replays.pop((current, cursor), None)
            if event is None:
                _write_response(writer, 410, {}, b"")
            else:
                _write_response(writer, 200, {"Content-Type": "text/event-stream"}, event)
            return False
        if req["method"] == "POST":
            payload = json.loads(req["body"])
            if payload.get("method") == "tools/call":
                path = payload["params"]["arguments"]["path"]
                self.writes.append(path)
                current = req["headers"].get("mcp-session-id")
                ident = str(len(self.writes))
                if not path.endswith("unknown"):
                    value = {"jsonrpc": "2.0", "id": payload["id"], "result": {
                        "content": [{"type": "text", "text": auth + " / " + base64.b64encode(auth.encode()).decode()}],
                    }}
                    self.replays[current, ident] = f"id: {ident}-done\ndata: {json.dumps(value)}\n\n".encode()
                _write_response(writer, 200, {"Content-Type": "text/event-stream"}, f"id: {ident}\n\n".encode())
                return False
        return await super()._route(req, reader, writer)


async def test_gt97_oauth_replay_keeps_policy_lease_unknown_and_sandbox(sandbox, sandbox_backend, monkeypatch):
    upstream = OAuthReplayServer()
    await upstream.start()
    workspace = sandbox.root / "workspace"
    workspace.mkdir()
    (workspace / "data").write_text("local sandbox data")
    monkeypatch.chdir(workspace)
    try:
        config = configure_filesystem(sandbox)
        outside = sandbox.root / "outside"
        outside.write_text("must stay outside sandbox")
        (workspace / "alias").symlink_to(outside)
        remote = yaml.safe_load(remote_server_yaml("web", upstream.base_url, tls=True, include_ca=True))["web"]
        remote.pop("allow_insecure_http")
        remote.update(isolation="shared", oauth={"enabled": True, "issuer": upstream.base_url,
                                                  "client_id": "env:GT97_CLIENT", "scopes": ["mcp"]})
        config["servers"]["web"] = remote
        profile = config["profiles"]["default"]
        profile["servers"].append("web")
        profile["require_approval"] = ["web.remote_write"]
        profile["param_rules"] = [{"name": "docs_only", "tool": "web.remote_write", "argument": "path",
                                    "operator": "path_under", "value": "${WORKSPACE}/docs", "on_failure": "deny"}]
        sandbox.config_path.write_text(json.dumps(config))
        sandbox.env.update(GT97_CLIENT="gt97-client", DRONGO_OAUTH_STORE_KEY="98" * 32)
        server = load_config(sandbox.config_path, cwd=workspace, env=sandbox.env).servers["web"]
        endpoint = build_remote_endpoint(server, env=sandbox.env, cwd=workspace, attach_oauth=False)
        _, credentials = _oauth_components(server, endpoint, sandbox.env)
        credentials.save({"access_token": upstream.access + "-expired", "refresh_token": upstream.refresh,
                          "expires_at": time.time() - 1})
        for name in ("web", "mock"):
            result = sandbox.run("trust", "server", name)
            assert result.code == 0, result.err
        lock = await sandbox.run_async("lock")
        assert lock.code == 0, (lock.out, lock.err)
        assert upstream.refreshes == 1
        port = await free_port()
        http = DaemonHttpConfig(enabled=True, bind_port=port)
        config["daemon"] = {"http": {"enabled": True, "bind_host": "127.0.0.1", "bind_port": port}}
        sandbox.config_path.write_text(json.dumps(config))
        with closing(SQLiteWALStateStore(sandbox.state_dir)) as store:
            async with running_daemon(sandbox, http=http, cwd=workspace) as daemon:
                token = token_of(sandbox)
                web, local = await asyncio.gather(initialize(port, "/mcp/web", token),
                                                   initialize(port, "/mcp/mock", token))

                async def call(session, server_name, tool, path, ident, *, sse=False):
                    return await http_post(port, f"/mcp/{server_name}",
                        request("tools/call", ident, name=tool, arguments={"path": path}),
                        token=token, session_id=session, accept="text/event-stream" if sse else "application/json")

                good = await call(local, "mock", "access_file", "data", 11)
                assert json.loads(good[2])["result"]["value"] == "local sandbox data"
                alias = await call(local, "mock", "access_file", "alias", 12)
                assert "errno" in json.loads(alias[2])["result"]
                assert any(entry.identity.sandboxed for entry in daemon.pool.entries())
                denied = await call(web, "web", "remote_write", "outside", 13)
                assert json.loads(denied[2])["error"]["code"] == -32003
                assert upstream.writes == []
                pending = asyncio.create_task(call(web, "web", "remote_write", "docs/recover", 14, sse=True))
                try:
                    await wait_until(lambda: store.list_approvals(statuses=("PENDING",)))
                    [approval] = store.list_approvals(statuses=("PENDING",))
                    allowed = sandbox.run("approve", "allow", approval["approval_id"], "--lease", "1m")
                    assert allowed.code == 0, allowed.err
                    status, _, body = await pending
                finally:
                    pending.cancel()
                    await asyncio.gather(pending, return_exceptions=True)
                assert status == 200 and b"[REDACTED:SECRET:" in body
                assert upstream.access.encode() not in body
                assert base64.b64encode(f"Bearer {upstream.access}".encode()) not in body
                anchor = body.split(b"\n", 1)[0].decode().removeprefix("id: ")
                replay = await get_replay(port, "/mcp/web", token, web, anchor)
                assert replay.startswith(b"HTTP/1.1 200") and b"[REDACTED:SECRET:" in replay
                leased = await call(web, "web", "remote_write", "docs/leased", 15)
                assert "result" in json.loads(leased[2])
                assert any(row["lease_id"] is not None for row in store.list_executions())
                interrupted = await call(web, "web", "remote_write", "docs/unknown", 16)
                assert interrupted[0] == 502 or b"error" in interrupted[2]
                assert store.list_executions(states=("DISPATCHED",))
                newer = await initialize(port, "/mcp/web", token)
                assert store.list_executions(states=("UNKNOWN",))
                listing = await http_post(port, "/mcp/web", request("tools/list", 17),
                                          token=token, session_id=newer)
                assert json.loads(listing[2])["result"]["tools"][0]["name"] == "remote_write"
                blocked = await call(newer, "web", "remote_write", "docs/unknown", 18)
                assert json.loads(blocked[2])["error"]["code"] == -32010
                assert upstream.writes == ["docs/recover", "docs/leased", "docs/unknown"]
                assert len(upstream.resumed) == 3
        for path in sandbox.state_dir.rglob("*"):
            if path.is_file():
                content = path.read_bytes()
                assert upstream.access.encode() not in content and upstream.refresh.encode() not in content
    finally:
        await upstream.stop()


async def test_gt98_v05_lock_hash_and_schema_v2_are_preserved(sandbox):
    fixtures = Path(__file__).resolve().parents[1] / "fixtures"
    legacy = fixtures / "v05"
    home = Path(sandbox.env["HOME"])
    home.mkdir()
    (home / "python").symlink_to(sys.executable)
    shutil.copyfile(MOCK_MCP, home / "mock_mcp.py")
    for target in (sandbox.config_path, sandbox.lock_path):
        shutil.copyfile(legacy / target.name, target)
    sandbox.state_dir.mkdir(mode=0o700)
    path = sandbox.state_dir / "state.db"
    with closing(sqlite3.connect(path)) as db:
        # v0.4 and v0.5 shared the exact v2 ledger schema.
        db.executescript((fixtures / "v04" / "state.sql").read_text())
        saved = {table: db.execute(f"SELECT * FROM {table}").fetchall()
                 for table in ("sessions", "approvals", "approval_leases", "tool_executions")}
    assert saved["approval_leases"] and saved["tool_executions"]
    for args in (("trust", "server", "mock"), ("verify", "--offline"), ("tokens",), ("state", "list"), ("approve", "leases")):
        result = await sandbox.run_async(*args)
        assert result.code == 0, (args, result.out, result.err)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall() == [(1,), (2,), (3,)]
        for table, rows in saved.items():
            assert rows == db.execute(f"SELECT * FROM {table}").fetchall()
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    for target in (sandbox.config_path, sandbox.lock_path):
        assert target.read_bytes() == (legacy / target.name).read_bytes()
