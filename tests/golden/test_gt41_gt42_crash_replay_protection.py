"""GT-41 + GT-42: crash replay protection end-to-end over a real `wrap` process
(SPEC-v0.2 §10.4).

A real `wrap` subprocess is driven over its stdio frames, forwards a `tools/call` whose
response the upstream holds (deterministic `delay_method`), and is then killed with
SIGKILL while the call is in flight. The ledger holds DISPATCHED for a session whose pid
is gone; the next `state list` sweep turns it into UNKNOWN and closes the dead session.
A fresh session then gets -32010 for the same arguments (the upstream never hears the
retry), different arguments are untouched, and after `drongo state resolve` the same
arguments forward again (GT-42).
"""

from __future__ import annotations

import asyncio
import json
import signal
import sys

import pytest
from conftest import DEFAULT_PROFILES_YAML, DrongoSandbox, error_code, lock_for_wrap, wait_until, wrapped

from drongo.storage import SQLiteWALStateStore

MAIN = "from drongo.cli.main import main\nmain()"
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "gt41", "version": "0.0"},
    },
}


class WrapClient:
    """Drives a real wrap subprocess over newline-delimited JSON-RPC frames."""

    def __init__(self, process: asyncio.subprocess.Process) -> None:
        self.process = process

    async def send(self, payload: dict) -> None:
        self.process.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
        await self.process.stdin.drain()

    async def recv_response(self, request_id: int, *, timeout: float = 30.0) -> dict:
        async def read() -> dict:
            while True:
                line = await asyncio.wait_for(self.process.stdout.readline(), timeout=timeout)
                message = json.loads(line)
                if message.get("id") == request_id:
                    return message

        return await asyncio.wait_for(read(), timeout=timeout)


def _ledger(sandbox: DrongoSandbox) -> list[dict]:
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        return store.list_executions()
    finally:
        store.close()


def _sessions(sandbox: DrongoSandbox) -> list[dict]:
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        return store.list_sessions()
    finally:
        store.close()


async def test_gt41_gt42_sigkilled_dispatch_blocks_retries_until_resolved(
    sandbox: DrongoSandbox, spawn_log: list
) -> None:
    pid_file = sandbox.root / "mock.pid"
    sandbox.write_config(
        sandbox.mock_server_yaml(extra_args=[f"--pid-file={pid_file}"]),
        profiles_yaml=DEFAULT_PROFILES_YAML,  # the default profile allows mock.read_*
    )
    await lock_for_wrap(sandbox)
    sandbox.update_behavior(delay_method=["tools/call:30000"])  # held response: the call stays in flight

    process = await asyncio.create_subprocess_exec(
        sys.executable, "-c", MAIN, "wrap", "mock",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=str(sandbox.root),
        env=sandbox.env,
    )
    client = WrapClient(process)
    try:
        await client.send(INITIALIZE)
        handshake = await client.recv_response(1)
        assert "result" in handshake
        await client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        # The live session is READY once its startup verification has passed.
        await wait_until(
            lambda: any(row["fsm_state"] == "READY" for row in _sessions(sandbox)),
            what="startup verification of the wrap subprocess",
        )

        # The dispatch commits before the frame reaches the upstream's stdin
        # (SPEC-v0.2 §6.1); the upstream holds the response, so the call stays in flight.
        await client.send(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file"}}
        )
        await wait_until(
            lambda: any(record["state"] == "DISPATCHED" for record in _ledger(sandbox)),
            what="the in-flight dispatch",
        )
        assert len(_ledger(sandbox)) == 1
    finally:
        import os

        os.kill(int(pid_file.read_text(encoding="utf-8")), signal.SIGKILL)  # the orphaned mock
        process.kill()
        await process.wait()

    # The killed session is closed and its in-flight dispatch becomes UNKNOWN.
    sandbox.run("state", "list")
    (record,) = _ledger(sandbox)
    assert record["state"] == "UNKNOWN"
    (session,) = _sessions(sandbox)
    assert session["fsm_state"] == "CLOSED" and session["closed_at"] is not None

    # The retry runs with the delay disarmed, so a forwarded call answers normally.
    sandbox.update_behavior(delay_method=[])
    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file"]

        blocked = await proxy.call_tool("read_file")
        assert error_code(blocked) == -32010
        assert blocked.raw["error"]["data"]["reason"] == "EXECUTION_STATE_UNKNOWN"
        assert blocked.raw["error"]["data"]["exec_id"] == record["exec_id"]

        unharmed = await proxy.call_tool("read_file", {"path": "/tmp/other"})
        assert unharmed.error is None  # different arguments were never blocked

        # GT-42: resolving the record unblocks the very same arguments.
        resolved = sandbox.run("state", "resolve", record["exec_id"], "--note", "checked the mock's log")
        assert resolved.code == 0, resolved.err
        forwarded = await proxy.call_tool("read_file")
        assert forwarded.error is None

    assert proxy.exit_code == 0
    seen_args = [call["params"].get("arguments", {}) for call in sandbox.recorded_requests("tools/call")]
    assert seen_args == [{}, {"path": "/tmp/other"}, {}]  # the blocked retry reached upstream zero times
    assert sorted(record["state"] for record in _ledger(sandbox)) == [
        "COMPLETED",
        "COMPLETED",
        "RESOLVED",  # the swept record, resolved by hand
    ]
