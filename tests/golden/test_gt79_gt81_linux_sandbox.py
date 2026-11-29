"""M23 acceptance against real Linux namespaces, with a separate refusal control."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import sys
from pathlib import Path

import pytest
import yaml
from conftest import MOCK_MCP, DrongoSandbox, wrapped
from daemon_gt_helpers import running_daemon

from drongo.config import ConfigError, IntegrityConfig, SandboxConfig, ServerConfig
from drongo.process import spawn_server_stdio
from drongo.sandbox import linux


@pytest.fixture
async def bwrap_ready():
    if sys.platform != "linux":
        pytest.skip("requires Linux bubblewrap")
    try:
        return await linux.probe_bwrap("none")
    except ConfigError as exc:
        if os.environ.get("DRONGO_CI_REQUIRE_SANDBOX") == "1":
            pytest.fail(str(exc))
        pytest.skip(str(exc))


def _server(
    script: str, policy: SandboxConfig, args: tuple[str, ...] = ()
) -> ServerConfig:
    return ServerConfig(
        name="probe",
        transport="stdio",
        command=sys.executable,
        args=("-c", script, *args),
        env_allowlist=(),
        env={},
        secrets={},
        integrity=IntegrityConfig("dev_unpinned"),
        isolation="per-workspace",
        sandbox=policy,
    )


async def _run(server: ServerConfig, cwd: Path, env: dict[str, str], **secrets: str):
    process = await spawn_server_stdio(server, cwd=cwd, host_env=env, secrets=secrets)
    try:
        stdout, stderr = await asyncio.wait_for(process.proc.communicate(), 10)
        assert process.returncode == 0, stderr.decode(errors="replace")
        return json.loads(stdout)
    finally:
        await process.terminate_process_group()


async def test_gt79_host_files_are_hidden_even_under_allowed_parent(
    tmp_path, bwrap_ready, spawn_log
):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    env = {
        "HOME": str(workspace),
        "DRONGO_STATE_DIR": str(workspace / "state"),
        "DRONGO_HOME": str(workspace / "config"),
        "M23_PASSTHROUGH": "expected",
        "M23_UNDECLARED": "unavailable",
    }
    sensitive = {
        "state/state.db": b"state",
        "state/drongod.token": b"token",
        "state/audit.jsonl": b"audit",
        "config/drongo.lock": b"lock",
        ".ssh/id_test": b"ssh",
        ".aws/credentials": b"aws",
        ".gnupg/key": b"gpg",
        "explicit-deny": b"custom",
    }
    for relative, content in sensitive.items():
        file = workspace / relative
        file.parent.mkdir(exist_ok=True)
        file.write_bytes(content)
    outside = tmp_path / "outside"
    outside.write_text("host data")
    (workspace / "external-link").symlink_to(outside)
    (workspace / "secret-link").symlink_to(workspace / ".ssh/id_test")
    with (
        socket.socket(socket.AF_UNIX) as control,
        socket.socket(socket.AF_UNIX) as other,
    ):
        control.bind(str(workspace / "state/drongod.sock"))
        other.bind(str(workspace / "external-agent.sock"))
        ro = workspace / "readonly"
        ro.mkdir()
        (ro / "fixture").write_text("visible")
        script = """
import json, os, pathlib, socket, sys
paths = json.loads(sys.argv[1])
blocked = []
for path in paths:
    try:
        with open(path, "rb") as file:
            file.read()
    except OSError:
        try:
            with open(path, "r+b") as file:
                file.write(b"unexpected")
        except OSError:
            blocked.append(path)
try:
    os.chmod(".ssh", 0o700)
except OSError:
    mask_is_readonly = True
else:
    mask_is_readonly = False
try:
    pathlib.Path("readonly/created").write_text("unexpected")
except OSError:
    readonly_is_enforced = True
else:
    readonly_is_enforced = False
try:
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
except PermissionError:
    host_socket_blocked = True
else:
    host_socket_blocked = False
try:
    socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
except PermissionError:
    datagram_pair_blocked = True
else:
    datagram_pair_blocked = False
a, b = socket.socketpair()
with a, b:
    a.sendall(b"ok")
    assert b.recv(2) == b"ok"
pathlib.Path("written").write_text("sandbox-only test")
assert pathlib.Path("readonly/fixture").read_text() == "visible"
fds = [num for num in os.listdir("/proc/self/fd") if os.path.exists("/proc/self/fd/" + num)]
print(json.dumps(dict(blocked=blocked, mask_is_readonly=mask_is_readonly,
    readonly=readonly_is_enforced, fds=sorted(fds), host_socket_blocked=host_socket_blocked,
    datagram_pair_blocked=datagram_pair_blocked,
    secret_received=bool(os.environ.get("M23_TEST_SECRET")),
    included=os.environ.get("M23_PASSTHROUGH"), excluded=os.environ.get("M23_UNDECLARED"))))
"""
        paths = [*sensitive, "external-link", "secret-link", str(outside)]
        policy = SandboxConfig(
            enabled=True,
            rw_paths=("${WORKSPACE}", "${WORKSPACE}/.ssh"),
            ro_paths=("${WORKSPACE}/readonly",),
            deny_paths=("${WORKSPACE}/explicit-deny",),
            env_passthrough=("M23_PASSTHROUGH",),
        )
        secret = "synthetic-M23-credential-marker"
        result = await _run(
            _server(script, policy, (json.dumps(paths),)),
            workspace,
            env,
            M23_TEST_SECRET=secret,
        )
    assert result == {
        "blocked": paths,
        "mask_is_readonly": True,
        "readonly": True,
        "fds": ["0", "1", "2"],
        "host_socket_blocked": True,
        "datagram_pair_blocked": True,
        "secret_received": True,
        "included": "expected",
        "excluded": None,
    }
    assert (workspace / "written").read_text() == "sandbox-only test"
    assert outside.read_text() == "host data"
    assert not (ro / "created").exists()
    for relative, content in sensitive.items():
        assert (workspace / relative).read_bytes() == content
    assert (workspace / "state/drongod.sock").is_socket()
    assert all(secret not in " ".join(spawn.argv) for spawn in spawn_log)


async def test_gt79_cli_probe_standalone_and_daemon_launch_in_sandbox(
    sandbox: DrongoSandbox, bwrap_ready, spawn_log
):
    workspace = sandbox.root
    # The CLI fixtures keep state and config below the workspace. Create the
    # protected mountpoints so compiling the parent grant is safe.
    sandbox.state_dir.mkdir(exist_ok=True, mode=0o700)
    home = Path(sandbox.env["HOME"])
    for name in (".ssh", ".aws", ".gnupg"):
        (home / name).mkdir(parents=True)
    local_mock = workspace / "mock_mcp.py"
    shutil.copyfile(MOCK_MCP, local_mock)
    args = (
        str(local_mock),
        f"--behavior-file={sandbox.behavior_path}",
        f"--record-file={sandbox.record_path}",
        f"--tools-file={sandbox.tools_path}",
    )
    sandbox.write_config(sandbox.mock_server_yaml(raw_args=args))
    config = yaml.safe_load(sandbox.config_path.read_text())
    config["servers"]["mock"]["sandbox"] = {
        "enabled": True,
        "rw_paths": ["${WORKSPACE}"],
    }
    sandbox.config_path.write_text(json.dumps(config))
    # Backend checks and locked MCP probe both execute real bwrap.
    locked = await sandbox.run_async("lock", "--trust-new")
    assert locked.code == 0, locked.err
    async with wrapped(sandbox, daemon_mode="standalone") as session:
        assert await session.reach_ready() == ["read_file"]
    async with (
        running_daemon(sandbox),
        wrapped(sandbox, daemon_mode="require") as session,
    ):
        assert await session.reach_ready() == ["read_file"]
    assert (
        sum(
            spawn.argv[0] == bwrap_ready and str(local_mock) in spawn.argv
            for spawn in spawn_log
        )
        == 3
    )


async def test_gt80_network_none_rejects_host_endpoint(
    tmp_path, bwrap_ready, spawn_log
):
    accepted = asyncio.Event()

    async def accept(_reader, writer):
        accepted.set()
        writer.write(b"ok")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    listener = await asyncio.start_server(accept, "127.0.0.1", 0)
    async with listener:
        port = listener.sockets[0].getsockname()[1]
        script = """
import json, socket, sys
connected = False
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=1) as client:
        connected = client.recv(2) == b"ok"
except OSError:
    pass
inbound_blocked = False
with socket.socket() as endpoint:
    try:
        endpoint.bind(("127.0.0.1", 0))
    except PermissionError:
        inbound_blocked = True
print(json.dumps([connected, inbound_blocked]))
"""
        env = {
            "HOME": str(tmp_path / "home"),
            "DRONGO_HOME": str(tmp_path / "config"),
            "DRONGO_STATE_DIR": str(tmp_path / "state"),
        }
        cwd = tmp_path / "workspace"
        cwd.mkdir()
        for network, expected in (("none", False), ("outbound", True)):
            policy = SandboxConfig(enabled=True, network=network)
            connected, inbound_blocked = await _run(
                _server(script, policy, (str(port),)),
                cwd,
                env,
            )
            assert connected is expected
            if network == "outbound":
                assert inbound_blocked
            assert accepted.is_set() is expected
        wrappers = [
            spawn.argv
            for spawn in spawn_log
            if spawn.argv[0] == bwrap_ready and "-c" in spawn.argv
        ]
        isolated, shared = wrappers
        assert "--unshare-net" in isolated and "--unshare-net" not in shared


@pytest.mark.skipif(sys.platform != "linux", reason="Linux backend availability test")
@pytest.mark.parametrize("failure", ["missing", "rejected"])
async def test_gt81_backend_failure_has_no_unsandboxed_start(
    tmp_path,
    monkeypatch,
    spawn_log,
    failure,
):
    marker = tmp_path / "bare-start"
    script = f"from pathlib import Path; Path({str(marker)!r}).touch()"
    env = {"HOME": str(tmp_path / "home")}
    if failure == "missing":
        monkeypatch.setattr(linux, "BWRAP", tmp_path / "missing-bwrap")
        diagnostic = "backend unavailable"
    else:
        monkeypatch.setattr(linux, "BWRAP", Path("/usr/bin/false"))
        diagnostic = "cannot establish isolation"
    with pytest.raises(ConfigError, match=diagnostic):
        await spawn_server_stdio(
            _server(script, SandboxConfig(enabled=True)),
            cwd=tmp_path,
            host_env=env,
            secrets={},
        )
    assert not marker.exists()
    assert len(spawn_log) == (0 if failure == "missing" else 1)
    assert all(script not in spawn.argv for spawn in spawn_log)
