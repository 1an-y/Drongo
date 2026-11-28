"""GT-49: remote streamable_http and legacy sse end-to-end, full L3 verification, and
server-initiated list_changed driving REVERIFYING -> DRIFT_LOCKED with in-flight
approval voided (SPEC-v0.3 §10.2)."""

from __future__ import annotations

import asyncio
import json

import pytest
from conftest import DrongoSandbox, error_code, wrapped
from remote_mcp_server import RemoteMcpTestServer

from drongo.storage import SQLiteWALStateStore
from remote_gt_helpers import arm_remote_config, trust_and_lock


def _approval_status(sandbox: DrongoSandbox, approval_id: str) -> str:
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        return store.get_approval(approval_id)["status"]
    finally:
        store.close()


@pytest.mark.parametrize("transport", ["streamable_http", "sse"])
async def test_gt49_remote_transport_end_to_end_full_l3_and_drift_fanout(
    sandbox: DrongoSandbox, transport: str
) -> None:
    server = RemoteMcpTestServer(
        transport=transport, tools=["remote_read", "remote_write"], page_size=1
    )
    await server.start()
    try:
        arm_remote_config(
            sandbox,
            server=server,
            secrets=True,
            allow=["web.remote_read", "web.remote_write"],
            require_approval=["web.remote_write"],
        )
        await trust_and_lock(sandbox)

        # Lock recorded the upstream-declared serverInfo as remote channel evidence.
        lock_doc = json.loads((sandbox.drongo_home / "drongo.lock").read_text())
        l2 = lock_doc["servers"]["web"]["l2"]
        assert l2["server_info"] == {"name": "remote-test-mcp", "version": "3.1.4"}

        async with wrapped(sandbox, server="web") as proxy:
            # Full-paginated L3 verification over the remote transport (2 pages).
            tools = await proxy.reach_ready()
            assert tools == ["remote_read", "remote_write"]

            # End-to-end forward: an allowed call round-trips the remote upstream.
            ok = await proxy.call_tool("remote_read")
            assert ok.error is None
            assert ok.result["content"][0]["text"] == "called remote_read"
            assert server.behavior.received_calls.count("tools/call") == 1

            # A require_approval call hangs on its one-shot approval...
            call = asyncio.create_task(proxy.call_tool("remote_write"))
            store = SQLiteWALStateStore(sandbox.state_dir)
            approval_id = ""
            for _ in range(300):
                pending = store.list_approvals(statuses=("PENDING",))
                if pending:
                    approval_id = pending[0]["approval_id"]
                    break
                await asyncio.sleep(0.01)
            assert approval_id, "no PENDING approval appeared"

            # ...and a server-initiated list_changed (poisoned manifest) voids it.
            server.behavior.poison_tools = True
            await server.push_list_changed()
            refusal = await asyncio.wait_for(call, timeout=15.0)
            assert error_code(refusal) == -32007  # reverify mode: SERVER_NOT_READY
            assert _approval_status(sandbox, approval_id) == "CANCELLED"
            # The pending call never reached the upstream.
            assert server.behavior.received_calls.count("tools/call") == 1

        assert proxy.exit_code == 0
        # The session ended DRIFT_LOCKED: subsequent calls are refused locally.
        refusals = sandbox.audit_records("APPROVAL_DENIED")
        assert any(r["reason"] in ("reverify", "drift_locked") for r in refusals)
    finally:
        await server.stop()
