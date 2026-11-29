"""M25 sandbox pool governance, parent-death reclamation and diagnostics."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from conftest import MOCK_MCP, error_code, lock_for_wrap, wait_until, wrapped
from daemon_gt_helpers import running_daemon

from drongo.config import ConfigError
from drongo.process import probe_sandbox
from drongo.runtime import RuntimeState
from drongo.storage import SQLiteWALStateStore
from drongo.transport.daemon_link import SOCKET_FILENAME, encode_control, split_frame


@pytest.fixture
async def sandbox_backend():
    try:
        return await probe_sandbox("none")
    except ConfigError as exc:
        pytest.skip(str(exc))


def configure(sandbox, *, extra_args=(), secrets=None, isolation="per-workspace"):
    sandbox.state_dir.mkdir(mode=0o700)
    for name in (".ssh", ".gnupg", ".aws"):
        (Path(sandbox.env["HOME"]) / name).mkdir(parents=True)
    local_mock = sandbox.root / "mock_mcp.py"
    shutil.copyfile(MOCK_MCP, local_mock)
    args = (
        str(local_mock),
        f"--behavior-file={sandbox.behavior_path}",
        f"--record-file={sandbox.record_path}",
        f"--tools-file={sandbox.tools_path}",
        *extra_args,
    )
    sandbox.write_config(
        sandbox.mock_server_yaml(raw_args=args, secrets=secrets), approval_timeout_ms=15000,
    )
    config = yaml.safe_load(sandbox.config_path.read_text())
    config["servers"]["mock"].update(
        isolation=isolation,
        sandbox={"enabled": True, "rw_paths": [str(sandbox.root.resolve())]},
    )
    sandbox.config_path.write_text(json.dumps(config))
    return config


def pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def descendants(pid: int) -> set[int]:
    rows = subprocess.check_output(["ps", "-ax", "-o", "pid=,ppid="], text=True)
    children = {}
    for row in rows.splitlines():
        child, parent = map(int, row.split())
        children.setdefault(parent, set()).add(child)
    tree = set(children.get(pid, ()))
    pending = list(tree)
    while pending:
        branch = children.get(pending.pop(), set()) - tree
        pending.extend(branch)
        tree.update(branch)
    return tree


async def test_gt84_sandbox_pool_lease_conflict_and_actual_unknown(
    sandbox, sandbox_backend, spawn_log, monkeypatch,
):
    secret = "synthetic-m25-value-for-redaction"
    sandbox.env["GT84_SOURCE"] = secret
    sandbox.set_tools(["echo_env"])
    config = configure(sandbox, extra_args=("--echo-env",), secrets={"PRIVATE": "env:GT84_SOURCE"})
    profile = config["profiles"]["default"]
    profile["require_approval"] = ["mock.echo_env"]
    profile["param_rules"] = [{
        "name": "docs_only", "tool": "mock.echo_env", "argument": "path",
        "operator": "path_under", "value": "${WORKSPACE}/docs", "on_failure": "deny",
    }]
    sandbox.config_path.write_text(json.dumps(config))
    workspace = sandbox.root / "project"
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    await lock_for_wrap(sandbox)
    sandbox.clear_record()
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        async with running_daemon(sandbox) as daemon:
            async with (
                wrapped(sandbox, daemon_mode="require") as one,
                wrapped(sandbox, daemon_mode="require") as two,
            ):
                assert await asyncio.gather(one.reach_ready(), two.reach_ready()) == [["echo_env"]] * 2
                assert [row["attachments"] for row in daemon.pool.snapshot()] == [2]
                assert len(sandbox.recorded_requests("initialize")) == 1
                assert error_code(await two.call_tool("echo_env", {"path": "../denied"})) == -32003
                first = asyncio.create_task(one.call_tool("echo_env", {"path": "docs/approved"}))
                await wait_until(lambda: store.list_approvals(statuses=("PENDING",)))
                [approval] = store.list_approvals(statuses=("PENDING",))
                decision = await sandbox.run_async("approve", "allow", approval["approval_id"], "--lease", "1m")
                assert decision.code == 0, decision.err
                assert (await first).result["env"]["PRIVATE"] == "[REDACTED:SECRET:PRIVATE]"
                [lease] = store.list_leases()
                response = await two.call_tool("echo_env", {"path": "docs/concurrent"})
                assert response.result["env"]["PRIVATE"] == "[REDACTED:SECRET:PRIVATE]"
                assert any(row["lease_id"] == lease["lease_id"] for row in store.list_executions())

                # Replace the directory at the same path while the old instance is attached.
                workspace.rename(workspace.with_name("original"))
                workspace.mkdir()
                monkeypatch.chdir(workspace)
                await wait_until(lambda: one.state is two.state is RuntimeState.DRIFT_LOCKED)
                assert not store.list_leases()
                assert error_code(await two.call_tool("echo_env", {"path": "docs/rejected"})) == -32002
            await wait_until(lambda: not daemon.pool.entries())

            sandbox.update_behavior(delay_method=["tools/call:30000"])
            count = len(spawn_log)
            blocked = {"path": "docs/interrupted"}
            async with wrapped(sandbox, daemon_mode="require") as victim:
                assert await victim.reach_ready() == ["echo_env"]
                call = asyncio.create_task(victim.call_tool("echo_env", blocked))
                try:
                    await wait_until(lambda: store.list_approvals(statuses=("PENDING",)))
                    [approval] = store.list_approvals(statuses=("PENDING",))
                    assert (await sandbox.run_async("approve", "allow", approval["approval_id"])).code == 0
                    await wait_until(lambda: len(sandbox.recorded_requests("tools/call")) == 3)
                    launches = [spawn for spawn in spawn_log[count:] if "mock_mcp.py" in " ".join(spawn.argv)]
                    [launch] = launches
                    # On macOS kill sandbox-exec itself, leaving its owner to clean the group.
                    target = launch.pid if sys.platform == "linux" else next(iter(descendants(launch.pid)))
                    os.kill(target, signal.SIGKILL)
                    await wait_until(lambda: not daemon.pool.entries())
                finally:
                    call.cancel()
                    await asyncio.gather(call, return_exceptions=True)
            sandbox.update_behavior(delay_method=[])
            async with wrapped(sandbox, daemon_mode="require") as retry:
                assert await retry.reach_ready() == ["echo_env"]
                reply = await retry.call_tool("echo_env", blocked)
                assert error_code(reply) == -32010
                [unknown] = store.list_executions(states=("UNKNOWN",))
                assert unknown["exec_id"] == reply.error["data"]["exec_id"]
                assert len(sandbox.recorded_requests("tools/call")) == 3
    finally:
        store.close()
    for path in sandbox.state_dir.iterdir():
        if path.is_file():
            assert secret.encode() not in path.read_bytes()


@pytest.mark.parametrize("trigger", ["timeout", "cancel", "terminate", "parent-term", "kill"])
async def test_gt85_sandbox_process_tree_reclaimed(sandbox, sandbox_backend, trigger):
    # The sandbox upstream forks a real child, ignores TERM, and keeps stdio open.
    workspace = sandbox.root / "workspace"
    workspace.mkdir()
    script = workspace / "tree.py"
    script.write_text(
        "import os, signal, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "r, w = os.pipe()\n"
        "if os.fork():\n"
        "    os.close(w)\n"
        "    assert os.read(r, 1) == b'x'\n"
        "    print('tree ready', flush=True)\n"
        "else:\n"
        "    if sys.platform == 'linux': os.setsid()\n"
        "    os.write(w, b'x')\n"
        "while True: time.sleep(1)\n"
    )
    owner = r'''
import asyncio, os, signal, sys
from pathlib import Path
from drongo.config import IntegrityConfig, SandboxConfig, ServerConfig
from drongo.process import ProcessTimeoutError, run_with_watchdog, spawn_server_stdio

async def run():
    server = ServerConfig("tree", "stdio", sys.executable, (sys.argv[2],), (), {}, {},
                          IntegrityConfig("dev_unpinned"), sandbox=SandboxConfig(enabled=True))
    child = await spawn_server_stdio(server, cwd=Path.cwd(), host_env=os.environ, secrets={})
    assert await child.stdout.readline() == b"tree ready\n"
    print(child.pid, flush=True)
    await asyncio.to_thread(sys.stdin.readline)
    if sys.argv[1] == "timeout":
        try:
            await run_with_watchdog(child, asyncio.Event().wait(), timeout_ms=50)
        except ProcessTimeoutError:
            pass
        else:
            raise AssertionError("watchdog failed")
    elif sys.argv[1] == "cancel":
        started = asyncio.Event()
        async def pending():
            started.set()
            await asyncio.Event().wait()
        task = asyncio.create_task(run_with_watchdog(child, pending(), timeout_ms=20000))
        await started.wait()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        assert task.cancelled()
    else:
        await child.terminate_process_group()

asyncio.run(run())
'''
    env = {**sandbox.env, "TMPDIR": str(sandbox.root)}
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-c", owner, trigger, str(script.resolve()), cwd=workspace, env=env,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    pids = set()
    try:
        line = await asyncio.wait_for(process.stdout.readline(), 10)
        assert line, (await process.stderr.read()).decode()
        root = int(line)
        tree = descendants(root)
        assert len(tree) >= 2
        pids = {root, *tree}
        exit_code = 0
        if trigger in {"parent-term", "kill"}:
            signum = signal.SIGKILL if trigger == "kill" else signal.SIGTERM
            process.send_signal(signum)
            exit_code = -signum
        else:
            process.stdin.write(b"go\n")
        _, stderr = await asyncio.wait_for(process.communicate(), 8)
        assert process.returncode == exit_code, stderr.decode()
        await wait_until(lambda: not any(map(pid_exists, pids)), what=f"tree exit: {pids}")
        pids.clear()
        assert not list(sandbox.root.glob("drongo-seatbelt-*"))
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


async def test_gt86_doctor_and_offline_verify_check_backend(sandbox, sandbox_backend, spawn_log, monkeypatch):
    configure(sandbox)
    await lock_for_wrap(sandbox)
    before = len(spawn_log)
    doctor = await sandbox.run_async("doctor")
    assert doctor.code == 0 and sandbox_backend in doctor.out and "[mock] READY" in doctor.out
    assert sys.platform in doctor.out
    assert (await sandbox.run_async("verify", "--offline")).code == 0
    assert not any("mock_mcp.py" in " ".join(row.argv) for row in spawn_log[before:])

    missing = sandbox.root / "missing-sandbox-backend"
    monkeypatch.setattr("drongo.sandbox.linux.BWRAP", missing)
    monkeypatch.setattr("drongo.sandbox.macos.SANDBOX_EXEC", missing)
    before = len(spawn_log)
    for command in (("doctor",), ("verify", "--offline"), ("verify",)):
        result = await sandbox.run_async(*command)
        assert result.code == 3 and "backend unavailable" in result.out
        assert "[mock] UNAVAILABLE" in result.out
    assert len(spawn_log) == before


@pytest.mark.skipif(sys.platform != "linux", reason="Linux namespace refusal")
async def test_gt86_doctor_distinguishes_host_refusal(sandbox, monkeypatch, spawn_log):
    config = configure(sandbox)
    config["defaults"]["require_sandbox"] = True
    sandbox.config_path.write_text(json.dumps(config))
    # A trusted executable exists but returns a refusal for the capability probe.
    monkeypatch.setattr("drongo.sandbox.linux.BWRAP", Path("/usr/bin/false"))
    result = await sandbox.run_async("doctor")
    assert result.code == 3 and "cannot establish isolation" in result.out
    assert "require_sandbox: true" in result.out and "[mock] UNAVAILABLE" in result.out
    assert len(spawn_log) == 1 and spawn_log[0].argv[-1] == "/drongo-check"


async def test_gt84_pool_binding_conflict_is_refused_before_new_spawn(sandbox, sandbox_backend):
    configure(sandbox, isolation="per-session")
    await lock_for_wrap(sandbox)
    async with running_daemon(sandbox) as daemon:
        control = {
            "op": "attach", "server": "mock", "session_id": "duplicate",
            "l1_launch_hash": sandbox.lock_json()["servers"]["mock"]["l1_launch_hash"],
            "profile_name": "default", "secrets": {},
        }
        writers = []
        try:
            for name, expected in (("one", "attach_ok"), ("two", "attach_err")):
                workspace = sandbox.root / name
                workspace.mkdir()
                reader, writer = await asyncio.open_unix_connection(str(sandbox.state_dir / SOCKET_FILENAME))
                writers.append(writer)
                writer.write(encode_control({**control, "workspace_path": str(workspace)}))
                await writer.drain()
                reply, _ = split_frame((await asyncio.wait_for(reader.readline(), 5)).strip())
                assert reply["op"] == expected
            [entry] = daemon.pool.entries()
            assert entry.drift_locked and entry.attachments == 1
        finally:
            for writer in writers:
                writer.close()
                await writer.wait_closed()


async def test_gt85_daemon_reclaims_sandbox_after_live_verification_timeout(
    sandbox, sandbox_backend, spawn_log,
):
    config = configure(sandbox, isolation="shared")
    config["defaults"]["probe_timeout_ms"] = 500
    sandbox.config_path.write_text(json.dumps(config))
    await lock_for_wrap(sandbox)
    sandbox.update_behavior(hold_tools_list=True, ignore_stdin_eof=True)
    baseline = len(spawn_log)
    async with running_daemon(sandbox) as daemon, wrapped(sandbox, daemon_mode="require") as client:
        assert (await client.initialize()).error is None
        [launch] = [row for row in spawn_log[baseline:] if "mock_mcp.py" in " ".join(row.argv)]
        pids = {launch.pid, *descendants(launch.pid)}
        await client.initialized()
        await wait_until(lambda: not daemon.pool.entries())
        await wait_until(lambda: not any(map(pid_exists, pids)), what="timed-out pooled sandbox")
