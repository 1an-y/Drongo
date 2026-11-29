"""M22 acceptance for config, L1 trust/re-lock, and the v0.4.0 baseline."""

import asyncio
import json
import shutil
import sys
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from conftest import MOCK_MCP, DrongoSandbox, error_code, wrapped
from daemon_gt_helpers import running_daemon

from drongo.cli.daemon import SOCKET_FILENAME
from drongo.config import EXIT_CONFIG_ERROR, EXIT_DRIFT, EXIT_UNTRUSTED_PROBE, load_config
from drongo.integrity import compute_l1_launch_hash, load_lock, write_lock
from drongo.transport.daemon_link import encode_control, split_frame

_V04 = Path(__file__).resolve().parents[1] / "fixtures" / "v04"


def _update(sandbox: DrongoSandbox, /, *, defaults=None, **server_fields) -> None:
    config = yaml.safe_load(sandbox.config_path.read_text())
    config["defaults"].update(defaults or {})
    config["servers"]["mock"].update(server_fields)
    if config["servers"]["mock"].get("transport") in {"streamable_http", "sse"}:
        for key in ("command", "args", "env_allowlist"):
            config["servers"]["mock"].pop(key)
        config["servers"]["mock"]["url"] = "https://mcp.example.test/mcp"
    sandbox.config_path.write_text(json.dumps(config))


@pytest.mark.parametrize(
    "defaults, fields, diagnostic",
    [
        ({"require_sandbox": "true"}, {}, "defaults.require_sandbox"),
        ({"require_sandbox": True}, {}, "sandbox.enabled"),
        ({"require_sandbox": True}, {"sandbox": {"enabled": False}}, "sandbox.enabled"),
        ({}, {"sandbox": {"network": "host"}}, "sandbox.network"),
        ({}, {"sandbox": {"ro_paths": "/tmp"}}, "sandbox.ro_paths"),
        ({}, {"sandbox": {"rw_paths": [4]}}, "sandbox.rw_paths"),
        ({}, {"sandbox": {"deny_paths": ["${HOME}/../outside"]}}, "sandbox.deny_paths"),
        ({}, {"sandbox": {"env_passthrough": ["A=B"]}}, "sandbox.env_passthrough"),
        ({}, {"transport": "streamable_http", "sandbox": {}}, "only applies to stdio"),
        ({}, {"transport": "sse", "sandbox": None}, "only applies to stdio"),
        ({}, {"transport": "sse", "sandbox": {"enabled": False}}, "only applies to stdio"),
    ],
)
def test_gt76_invalid_declarations_are_refused(
    sandbox: DrongoSandbox, spawn_log, defaults, fields, diagnostic
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    _update(sandbox, defaults=defaults, **fields)
    result = sandbox.run("lock", "--trust-new")
    assert result.code == EXIT_CONFIG_ERROR
    assert diagnostic in result.err
    assert not spawn_log and not sandbox.lock_path.exists()


@pytest.mark.parametrize("isolation", ["shared", "per-profile"])
@pytest.mark.parametrize("field", ["ro_paths", "rw_paths", "deny_paths"])
def test_gt76_cross_workspace_pool_rejects_workspace_path(
    sandbox: DrongoSandbox, spawn_log, isolation, field
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    _update(sandbox, isolation=isolation, sandbox={field: ["${WORKSPACE}/data"]})
    result = sandbox.run("lock", "--trust-new")
    assert result.code == EXIT_CONFIG_ERROR
    assert f"sandbox.{field}[0]" in result.err and isolation in result.err
    assert not spawn_log


@pytest.mark.parametrize("isolation, network_fields, expected", [
    ("per-session", {}, "none"),
    ("per-workspace", {"network": "outbound"}, "outbound"),
])
def test_gt76_workspace_bound_pools_accept_sandbox(
    sandbox: DrongoSandbox, isolation, network_fields, expected
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    _update(
        sandbox, defaults={"require_sandbox": True}, isolation=isolation,
        sandbox={"enabled": True, "rw_paths": ["${WORKSPACE}/data"], **network_fields},
    )
    config = load_config(sandbox.config_path)
    assert config.defaults.require_sandbox
    policy = config.servers["mock"].sandbox
    assert policy is not None and policy.enabled and policy.network == expected
    assert policy.rw_paths == ("${WORKSPACE}/data",)
    assert policy.ro_paths == policy.deny_paths == policy.env_passthrough == ()


def test_gt76_global_gate_only_requires_local_servers(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    _update(sandbox, defaults={"require_sandbox": True}, transport="streamable_http")
    config = load_config(sandbox.config_path)
    assert config.defaults.require_sandbox
    assert config.servers["mock"].is_remote and config.servers["mock"].sandbox is None


def test_gt77_sandbox_declaration_drift_requires_trust_and_relock(
    sandbox: DrongoSandbox, spawn_log
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    _update(sandbox, sandbox={"ro_paths": ["/b", "/a", "/b"]})
    assert sandbox.run("lock", "--trust-new").code == 0
    first_hash = sandbox.lock_json()["servers"]["mock"]["l1_launch_hash"]

    spawn_log.clear()
    _update(sandbox, sandbox={"network": "none", "ro_paths": ["/a", "/b"], "enabled": False})
    assert sandbox.run("verify", "--offline").code == 0
    _update(sandbox, sandbox={"ro_paths": ["/a", "/b"], "network": "outbound"})
    offline = sandbox.run("verify", "--offline")
    assert offline.code == EXIT_DRIFT and "L1 launch config: DRIFT" in offline.out
    assert sandbox.run("verify").code == EXIT_DRIFT
    assert sandbox.run("lock").code == EXIT_UNTRUSTED_PROBE
    assert not spawn_log

    assert sandbox.run("trust", "server", "mock").code == 0
    assert not spawn_log
    assert sandbox.run("lock").code == 0
    assert len(spawn_log) == 1
    assert sandbox.lock_json()["servers"]["mock"]["l1_launch_hash"] != first_hash
    assert sandbox.run("verify", "--offline").code == 0


async def test_gt77_enabled_sandbox_never_starts_without_backend(
    sandbox: DrongoSandbox, spawn_log, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = sandbox.root / "missing-bwrap"
    monkeypatch.setattr("drongo.sandbox.linux.BWRAP", missing)
    monkeypatch.setattr("drongo.sandbox.macos.SANDBOX_EXEC", missing)
    started = sandbox.root / "upstream.pid"
    sandbox.write_config(sandbox.mock_server_yaml(extra_args=(f"--pid-file={started}",)))
    assert (await sandbox.run_async("lock", "--trust-new")).code == 0
    started.unlink()
    original_lock = sandbox.lock_path.read_bytes()
    _update(sandbox, sandbox={"enabled": True})

    drift = await sandbox.run_async("verify", "--offline")
    assert drift.code == EXIT_DRIFT and "L1 launch config: DRIFT" in drift.out
    assert (await sandbox.run_async("trust", "server", "mock")).code == 0
    blocked = await sandbox.run_async("lock")
    assert blocked.code == EXIT_CONFIG_ERROR
    assert "OS sandbox" in blocked.err
    assert sandbox.lock_path.read_bytes() == original_lock

    # Use a matching test lock to exercise online guards beyond L1 drift detection.
    lock = load_lock(sandbox.lock_path)
    server = load_config(sandbox.config_path).servers["mock"]
    l1 = compute_l1_launch_hash(server)
    lock.servers["mock"] = replace(lock.servers["mock"], l1_launch_hash=l1)
    write_lock(sandbox.lock_path, lock)
    offline = await sandbox.run_async("verify", "--offline")
    assert offline.code == EXIT_CONFIG_ERROR and "backend unavailable" in offline.out
    online = await sandbox.run_async("verify")
    assert online.code == EXIT_CONFIG_ERROR and "OS sandbox" in online.out

    patch = (
        "from pathlib import Path; from drongo.sandbox import linux, macos; "
        f"linux.BWRAP = macos.SANDBOX_EXEC = Path({str(missing)!r})"
    )
    direct = await asyncio.to_thread(sandbox.run_patched, patch, "wrap", "--standalone", "mock")
    assert direct.returncode == EXIT_CONFIG_ERROR
    assert "OS sandbox" in direct.stderr
    async with running_daemon(sandbox) as daemon:
        reader, writer = await asyncio.open_unix_connection(str(sandbox.state_dir / SOCKET_FILENAME))
        try:
            writer.write(encode_control({
                "op": "attach", "server": "mock", "l1_launch_hash": l1, "secrets": {},
                "session_id": "sandbox-gt77", "workspace_path": str(sandbox.root),
                "profile_name": "default",
            }))
            await writer.drain()
            reply = await asyncio.wait_for(reader.readline(), timeout=5)
            control, _ = split_frame(reply.strip())
            assert control is not None and control["op"] == "attach_err"
            assert not daemon.pool.entries()
        finally:
            writer.close()
            await writer.wait_closed()
    assert not started.exists()
    assert not any(str(MOCK_MCP) in spawn.argv for spawn in spawn_log[1:])


async def test_gt78_v04_config_and_lock_work_without_relocking(sandbox: DrongoSandbox) -> None:
    home = Path(sandbox.env["HOME"])
    home.mkdir()
    (home / "python").symlink_to(sys.executable)
    shutil.copyfile(MOCK_MCP, home / "mock_mcp.py")
    for target in (sandbox.config_path, sandbox.lock_path):
        shutil.copyfile(_V04 / target.name, target)
    config = load_config(sandbox.config_path)
    assert not config.defaults.require_sandbox
    assert config.servers["mock"].sandbox is None

    assert (await sandbox.run_async("trust", "server", "mock")).code == 0
    result = await sandbox.run_async("verify", "--offline")
    assert result.code == 0 and "L1 launch config: OK" in result.out
    assert (await sandbox.run_async("tokens")).code == 0
    async with wrapped(sandbox, daemon_mode="standalone") as proxy:
        assert await proxy.reach_ready() == ["read_file"]
        assert (await proxy.call_tool("read_file", {"path": "notes.txt"})).error is None
        assert error_code(await proxy.call_tool("read_file", {"path": "../outside"})) == -32003

    for target in (sandbox.config_path, sandbox.lock_path):
        assert target.read_bytes() == (_V04 / target.name).read_bytes()
