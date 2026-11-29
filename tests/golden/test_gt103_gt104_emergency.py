"""Emergency controls across the daemon socket, clients, ledger and pool."""

import asyncio
import json
from contextlib import closing

import pytest
from conftest import APPROVAL_PROFILES_YAML, error_code, lock_for_wrap, wait_until, wrapped
from daemon_gt_helpers import running_daemon

from drongo.storage import SQLiteWALStateStore


async def emergency(sandbox, operation, *args):
    result = await sandbox.run_async(operation, *args, "--json")
    assert result.code == 0, result.err
    return json.loads(result.out)


async def test_gt103_freeze_persists_and_revokes_leases(sandbox):
    sandbox.write_config(sandbox.mock_server_yaml(), profiles_yaml=APPROVAL_PROFILES_YAML)
    await lock_for_wrap(sandbox)
    with closing(SQLiteWALStateStore(sandbox.state_dir)) as store:
        async with running_daemon(sandbox), wrapped(sandbox, daemon_mode="require") as client:
            await client.reach_ready()
            request = asyncio.create_task(client.call_tool("write_file", {"path": "approved"}))
            await wait_until(lambda: store.list_approvals(statuses=("PENDING",)))
            [approval] = store.list_approvals(statuses=("PENDING",))
            assert (await sandbox.run_async("approve", "allow", approval["approval_id"], "--lease", "1m")).code == 0
            assert (await request).error is None
            assert await emergency(sandbox, "freeze") == {
                "frozen": True, "revoked_leases": 1, "unknown_executions": 0,
            }
            assert store.list_leases() == []
            assert error_code(await client.call_tool("read_file", {})) == -32003
        async with running_daemon(sandbox), wrapped(sandbox, daemon_mode="require") as client:
            await client.reach_ready()
            assert error_code(await client.call_tool("read_file", {})) == -32003
            assert (await sandbox.run_async("unfreeze")).code == 3
            assert (await emergency(sandbox, "unfreeze", "--reason", "reviewed"))["frozen"] is False
            assert store.list_leases() == []
            assert (await client.call_tool("read_file", {})).error is None


@pytest.mark.parametrize("operation", [("panic",), ("freeze", "--terminate-inflight")])
async def test_gt104_terminate_marks_dispatched_unknown(sandbox, operation):
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    await check_interruption(sandbox, operation=operation)


async def check_interruption(sandbox, *, operation, tool="read_file", lease=False, process_ids=None):
    arguments = {"path": "target.txt"}
    with closing(SQLiteWALStateStore(sandbox.state_dir)) as store:
        if lease:
            async with running_daemon(sandbox), wrapped(sandbox, daemon_mode="require") as client:
                await client.reach_ready()
                approval_call = asyncio.create_task(client.call_tool(tool, {"path": "setup.txt"}))
                await wait_until(lambda: store.list_approvals(statuses=("PENDING",)))
                [approval] = store.list_approvals(statuses=("PENDING",))
                assert (await sandbox.run_async("approve", "allow", approval["approval_id"], "--lease", "1m")).code == 0
                assert (await approval_call).error is None
        sandbox.clear_record()
        sandbox.update_behavior(delay_method=["tools/call:30000"])
        async with running_daemon(sandbox) as daemon:
            async with wrapped(sandbox, daemon_mode="require") as client:
                await client.reach_ready()
                call = asyncio.create_task(client.call_tool(tool, arguments))
                try:
                    await wait_until(lambda: sandbox.recorded_requests("tools/call"))
                    [dispatched] = store.list_executions(states=("DISPATCHED",))
                    if process_ids is not None:
                        check_reaped = process_ids()
                    reason = "synthetic credential at /private/operator/path"
                    result = await sandbox.run_async(*operation, "--reason", reason, "--json")
                    assert result.code == 0, result.err
                    assert reason not in result.out + result.err + sandbox.audit_path.read_text()
                    assert json.loads(result.out) == {
                        "frozen": True, "revoked_leases": int(lease), "unknown_executions": 1,
                    }
                    assert not daemon.pool.entries()
                    if process_ids is not None:
                        await check_reaped()
                    assert store.get_execution(dispatched["exec_id"])["state"] == "UNKNOWN"
                finally:
                    call.cancel()
                    await asyncio.gather(call, return_exceptions=True)
            sandbox.update_behavior(delay_method=[])
            async with wrapped(sandbox, daemon_mode="require") as recovered:
                await recovered.reach_ready()
                blocked = await recovered.call_tool(tool, arguments)
                assert error_code(blocked) == -32010
                assert (await emergency(sandbox, "unfreeze", "--reason", "reviewed"))["frozen"] is False
                blocked = await recovered.call_tool(tool, arguments)
                assert error_code(blocked) == -32010
                identifier = blocked.error["data"]["exec_id"]
                assert identifier == dispatched["exec_id"]
                assert (await sandbox.run_async("state", "resolve", identifier, "--note", "checked")).code == 0
                retry = asyncio.create_task(recovered.call_tool(tool, arguments))
                if lease:
                    await wait_until(lambda: store.list_approvals(statuses=("PENDING",)))
                    [approval] = store.list_approvals(statuses=("PENDING",))
                    assert (await sandbox.run_async("approve", "allow", approval["approval_id"])).code == 0
                assert (await retry).error is None
