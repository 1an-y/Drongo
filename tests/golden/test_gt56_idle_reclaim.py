"""GT-56 covers live leases and real stdio/remote upstream reclamation."""

import asyncio
import os

import pytest
from conftest import DrongoSandbox, error_code, lock_for_wrap, wait_until, wrapped
from daemon_gt_helpers import running_daemon, write_daemon_block
from remote_gt_helpers import remote_server_yaml
from remote_mcp_server import RemoteMcpTestServer

from drongo.storage import SQLiteWALStateStore


@pytest.mark.parametrize("transport", ["streamable_http", "sse"])
async def test_gt56_mixed_pool_reuses_idle_instances_and_reaps_after_work(
    sandbox: DrongoSandbox,
    spawn_log: list,
    transport: str,
) -> None:
    def shared(yaml: str) -> str:
        return yaml.replace("    integrity:", "    isolation: shared\n    integrity:")

    remote = RemoteMcpTestServer(transport=transport, tools=["remote_read"])
    await remote.start()
    try:
        sandbox.env["WEB_TOKEN"] = "Bearer original-fixture-token"
        sandbox.write_config(
            shared(sandbox.mock_server_yaml())
            + shared(
                remote_server_yaml(
                    "web",
                    remote.base_url,
                    "/mcp" if transport == "streamable_http" else "/sse",
                    transport=transport,
                    secrets={"Authorization": "env:WEB_TOKEN"},
                )
            ),
            profiles_yaml="""  default:
    description: "Mixed test servers"
    servers: ["mock", "web"]
    allow: ["mock.read_*", "web.remote_read"]
    deny: []
""",
        )
        write_daemon_block(sandbox, idle_ttl_ms=1500)
        await lock_for_wrap(sandbox, delay_method=["tools/call:3200"])
        baseline = len(spawn_log)
        baseline_inits = remote.behavior.received_calls.count("initialize")
        remote.behavior.echo_auth = True
        async with running_daemon(sandbox, idle_ttl_ms=1500) as daemon:
            async with wrapped(sandbox) as local, wrapped(sandbox, server="web") as web:
                assert await asyncio.gather(local.reach_ready(), web.reach_ready()) == [
                    ["read_file"],
                    ["remote_read"],
                ]
                first_keys = {
                    row["server"]: row["pool_key"] for row in daemon.pool.snapshot()
                }
                local_pid = spawn_log[baseline].pid
                await asyncio.sleep(1.6)
                assert len(daemon.pool.snapshot()) == 2

            await wait_until(
                lambda: all(row["attachments"] == 0 for row in daemon.pool.snapshot())
            )
            async with wrapped(sandbox) as local, wrapped(sandbox, server="web") as web:
                assert await asyncio.gather(local.reach_ready(), web.reach_ready()) == [
                    ["read_file"],
                    ["remote_read"],
                ]
                assert len(spawn_log) == baseline + 1
                assert (
                    remote.behavior.received_calls.count("initialize")
                    == baseline_inits + 1
                )

                sandbox.env["WEB_TOKEN"] = "Bearer rotated-fixture-token"
                async with wrapped(sandbox, server="web") as rotated:
                    assert await rotated.reach_ready() == ["remote_read"]
                    keys = {
                        row["pool_key"]
                        for row in daemon.pool.snapshot()
                        if row["server"] == "web"
                    }
                    assert first_keys["web"] in keys and len(keys) == 2
                    first, second = await asyncio.gather(
                        web.call_tool("remote_read"),
                        rotated.call_tool("remote_read"),
                    )
                    for response in (first, second):
                        assert "[REDACTED:SECRET:Authorization]" in str(response.result)
                        assert "fixture-token" not in str(response.result)
                    assert set(remote.behavior.received_auth[-2:]) == {
                        "Bearer original-fixture-token",
                        "Bearer rotated-fixture-token",
                    }

                session_id = local.session.session_id
                call = asyncio.create_task(local.call_tool("read_file"))
                try:
                    await wait_until(
                        lambda: len(sandbox.recorded_requests("tools/call")) == 1
                    )
                finally:
                    call.cancel()
                    await asyncio.gather(call, return_exceptions=True)

            async with wrapped(sandbox) as recovery:
                assert await recovery.reach_ready() == ["read_file"]
                refused = await recovery.call_tool("read_file")
                assert error_code(refused) == -32010
                store = SQLiteWALStateStore(sandbox.state_dir)
                try:
                    execution = store.get_execution(refused.error["data"]["exec_id"])
                    assert execution["session_id"] == session_id
                    assert execution["state"] == "UNKNOWN"
                finally:
                    store.close()

            await asyncio.sleep(1.6)
            assert any(
                row["pool_key"] == first_keys["mock"] and row["in_flight"] == 1
                for row in daemon.pool.snapshot()
            )
            await wait_until(lambda: len(daemon.pool) == 0, timeout=5)
            await wait_until(lambda: not _pid_exists(local_pid))
    finally:
        await remote.stop()


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True
