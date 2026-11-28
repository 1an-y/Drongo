"""GT-53: the drongod UDS boundary (SPEC-v0.3 §10.3).

socket 0600 in a 0700 state dir; a foreign-UID peer is closed before reading a
single byte; a stale socket file refuses startup instead of being taken over; and
`daemon stop` removes socket/token/pid files and reclaims zero-or-more upstreams
cleanly (here: zero, since nothing attached)."""

from __future__ import annotations

import asyncio
import os
import signal
import sys
from contextlib import suppress

import pytest
from conftest import DrongoSandbox, lock_for_wrap, wrapped
from daemon_gt_helpers import (
    assert_private,
    free_port,
    running_daemon,
    write_daemon_block,
)

from drongo.cli.daemon import PID_FILENAME, SOCKET_FILENAME, TOKEN_FILENAME
from drongo.config import EXIT_CONFIG_ERROR


async def test_gt53_socket_permissions_and_cli_status(
    sandbox: DrongoSandbox, spawn_log: list
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    write_daemon_block(sandbox)

    async with running_daemon(sandbox):
        socket_path = sandbox.state_dir / SOCKET_FILENAME
        assert socket_path.exists()
        assert_private(socket_path, file_mode=0o600)
        assert_private(sandbox.state_dir, dir_mode=0o700)

        # The real CLI (separate process) talks to the same-UID socket.
        result = await asyncio.to_thread(sandbox.run_process, "daemon", "status")
        assert result.returncode == 0, result.stderr
        assert "0 pooled instance(s)" in result.stderr

    # Graceful stop removed every lifecycle file.
    assert not (sandbox.state_dir / SOCKET_FILENAME).exists()
    assert not (sandbox.state_dir / TOKEN_FILENAME).exists()
    # No MCP upstream was ever spawned (the recorded spawns are the CLI subprocesses
    # the test itself launched via run_process).
    assert not any("mock_mcp" in " ".join(entry.argv) for entry in spawn_log)


async def test_gt53_foreign_uid_connection_is_closed_zero_bytes_read(
    sandbox: DrongoSandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    write_daemon_block(sandbox)

    async with running_daemon(sandbox):
        # A different UID cannot be produced inside a non-root test process; the
        # credential check itself is simulated by substituting what the kernel would
        # report. Everything downstream of the check is the real code path. The
        # substitution is scoped: the second (healthy) daemon below must be untouched.
        with monkeypatch.context() as mp:
            mp.setattr("drongo.cli.daemon.peer_uid", lambda sock: os.getuid() + 4711)
            reader, writer = await asyncio.open_unix_connection(
                str(sandbox.state_dir / SOCKET_FILENAME)
            )
            try:
                assert await asyncio.wait_for(reader.read(1), timeout=5) == b""
            finally:
                writer.close()
                await writer.wait_closed()

    # The daemon is still healthy for same-UID peers afterwards.
    async with running_daemon(sandbox):
        result = await asyncio.to_thread(sandbox.run_process, "daemon", "status")
        assert result.returncode == 0


async def test_gt53_stale_socket_refuses_startup(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    stale = sandbox.state_dir / SOCKET_FILENAME
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_bytes(b"not a listening socket")

    result = await sandbox.run_async("daemon", "start")
    assert result.code == EXIT_CONFIG_ERROR, result.err
    # The stale file was NOT taken over or deleted by the refused start.
    assert stale.exists()


async def test_gt53_stop_when_not_running_is_exit_1(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    result = await asyncio.to_thread(sandbox.run_process, "daemon", "stop")
    assert result.returncode == 1
    assert "not running" in result.stderr


@pytest.mark.parametrize("action", ["stop", "sigterm", "sigint"])
async def test_gt53_cli_shutdown_reaps_connected_upstream(
    sandbox: DrongoSandbox, action: str
) -> None:
    upstream_pid = sandbox.root / "upstream.pid"
    sandbox.write_config(
        sandbox.mock_server_yaml(extra_args=(f"--pid-file={upstream_pid}",))
    )
    port = await free_port()
    write_daemon_block(sandbox, http_enabled=True, http_port=port)
    await lock_for_wrap(sandbox)
    upstream_pid.unlink()
    daemon = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "from drongo.cli.main import main; main()",
        "daemon",
        "start",
        env=sandbox.env,
        cwd=sandbox.root,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    sock = sandbox.state_dir / SOCKET_FILENAME
    token = sandbox.state_dir / TOKEN_FILENAME
    try:
        assert daemon.stderr is not None
        startup = await asyncio.wait_for(daemon.stderr.readline(), timeout=10)
        assert startup.startswith(b"[drongo] drongod: listening on "), startup
        assert token.exists()
        assert_private(sock, file_mode=0o600)
        async with wrapped(sandbox, daemon_mode="require") as proxy:
            assert await proxy.reach_ready() == ["read_file"]
            pid = int(upstream_pid.read_text())
            if action == "stop":
                stopped = await asyncio.to_thread(sandbox.run_process, "daemon", "stop")
                assert stopped.returncode == 0, stopped.stderr
                assert not sock.exists() and not token.exists()
            else:
                daemon.send_signal(
                    signal.SIGTERM if action == "sigterm" else signal.SIGINT
                )
            stdout, stderr = await asyncio.wait_for(daemon.communicate(), timeout=10)
            assert daemon.returncode == 0 and not stdout, stderr
            with pytest.raises(ProcessLookupError):
                os.kill(pid, 0)
        assert not sock.exists() and not token.exists()
    finally:
        if daemon.returncode is None:
            with suppress(ProcessLookupError):
                daemon.terminate()
            await asyncio.wait_for(daemon.communicate(), timeout=10)


async def test_gt53_detach_reports_startup_and_removes_pid(
    sandbox: DrongoSandbox,
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    started = await asyncio.to_thread(
        sandbox.run_process, "daemon", "start", "--detach"
    )
    assert started.returncode == 0, started.stderr
    pid = sandbox.state_dir / PID_FILENAME
    try:
        assert_private(pid, file_mode=0o600)
        status = await asyncio.to_thread(sandbox.run_process, "daemon", "status")
        assert status.returncode == 0, status.stderr
    finally:
        stopped = await asyncio.to_thread(sandbox.run_process, "daemon", "stop")
        assert stopped.returncode == 0, stopped.stderr
    assert not pid.exists() and not (sandbox.state_dir / SOCKET_FILENAME).exists()


async def test_gt53_corrupt_state_prevents_daemon_start(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    sandbox.state_dir.mkdir(exist_ok=True)
    (sandbox.state_dir / "state.db").write_bytes(b"invalid database")
    result = await asyncio.to_thread(sandbox.run_process, "daemon", "start", "--detach")
    assert result.returncode == 5, result.stderr
    assert not (sandbox.state_dir / SOCKET_FILENAME).exists()
    assert not (sandbox.state_dir / PID_FILENAME).exists()
