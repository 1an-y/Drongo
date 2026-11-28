"""GT-51: a remote tools/call whose POST was sent but which then hits a dead
connection (server closes without answering) stays conservative: the DISPATCHED
ledger record is never FAILED; the sweep turns it UNKNOWN; the same-arguments
retry is blocked with -32010 (zero new upstream receives) until
`drongo state resolve` restores normal forwarding (SPEC-v0.3 §10.2, §2.5)."""

from __future__ import annotations

import asyncio

from conftest import DrongoSandbox, error_code, wrapped
from remote_mcp_server import RemoteMcpTestServer
from remote_gt_helpers import arm_remote_config, trust_and_lock

from drongo.storage import SQLiteWALStateStore


def _unknown_exec_id(sandbox: DrongoSandbox) -> str:
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        records = store.list_executions(states=("UNKNOWN",))
        assert records, "no UNKNOWN record after the sweep"
        return records[0]["exec_id"]
    finally:
        store.close()


async def test_gt51_remote_broken_call_is_unknown_and_blocks_retry(
    sandbox: DrongoSandbox,
) -> None:
    server = RemoteMcpTestServer(transport="streamable_http", tools=["remote_write"])
    await server.start()
    try:
        arm_remote_config(sandbox, server=server, secrets=False, allow=["web.remote_write"])
        await trust_and_lock(sandbox)

        # Session 1: dispatch a call, then the server dies without answering.
        async with wrapped(sandbox, server="web") as proxy:
            assert await proxy.reach_ready() == ["remote_write"]
            server.behavior.hang_then_close = True
            call = asyncio.create_task(proxy.call_tool("remote_write", timeout=30.0))
            # The upstream dies; the (LIVE) session cannot keep serving, so wrap ends.
            await asyncio.wait_for(asyncio.shield(proxy._task), timeout=20.0)
            call.cancel()
            assert server.behavior.received_calls.count("tools/call") == 1  # POST reached

        assert proxy.exit_code == 0  # the client closed an already-dead session: exit 0
        # Later sessions must handshake normally: the -32010 gate blocks the retry
        # before any forwarding, so the hang behavior is no longer needed.
        server.behavior.hang_then_close = False

        # The ledger record must exist as DISPATCHED and then sweep to UNKNOWN — never
        # FAILED (a FAILED mark would mean drongo claims to know the upstream failed).
        store = SQLiteWALStateStore(sandbox.state_dir)
        try:
            dispatched = store.list_executions(states=("DISPATCHED",))
            assert dispatched, "the call was not recorded as DISPATCHED"
            assert dispatched[0]["state"] == "DISPATCHED"
        finally:
            store.close()

        listed = sandbox.run("state", "list")
        assert listed.code == 0, listed.err
        exec_id = _unknown_exec_id(sandbox)

        # Session 2: the same-arguments retry is blocked (-32010) and the upstream
        # receives nothing new.
        async with wrapped(sandbox, server="web") as proxy:
            assert await proxy.reach_ready() == ["remote_write"]
            refused = await proxy.call_tool("remote_write")
            assert error_code(refused) == -32010
            assert refused.error["data"]["exec_id"] == exec_id
            assert server.behavior.received_calls.count("tools/call") == 1  # zero new

        # Human verification lifts the block; the same call forwards normally again.
        resolved = sandbox.run("state", "resolve", exec_id, "--note", "never executed upstream")
        assert resolved.code == 0, resolved.err
        async with wrapped(sandbox, server="web") as proxy:
            assert await proxy.reach_ready() == ["remote_write"]
            ok = await proxy.call_tool("remote_write")
            assert ok.error is None
            assert ok.result["content"][0]["text"] == "called remote_write"
            assert server.behavior.received_calls.count("tools/call") == 2
    finally:
        await server.stop()
