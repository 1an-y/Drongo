"""GT-58 validates the standalone and daemon-backed wrap entry points."""

import asyncio

from conftest import DrongoSandbox, lock_for_wrap, wait_until, wrapped
from daemon_gt_helpers import running_daemon

from drongo.protocol import serialize_jsonrpc


async def test_gt58_wrap_modes_attach_or_fall_back(
    sandbox: DrongoSandbox, spawn_log: list
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)

    async def transcript(proxy):
        initialized = await proxy.initialize()
        await proxy.initialized()
        tools = await proxy.list_tools()
        assert [tool["name"] for tool in tools.result["tools"]] == ["read_file"]
        return [serialize_jsonrpc(message.raw) for message in (initialized, tools)]

    async with wrapped(sandbox) as proxy:
        fallback = await transcript(proxy)
    assert proxy.exit_code == 0
    async with wrapped(sandbox, daemon_mode="standalone") as proxy:
        assert fallback == await transcript(proxy)
    baseline = len(spawn_log)
    refused = await asyncio.to_thread(
        sandbox.run_process, "wrap", "mock", "--require-daemon"
    )
    assert refused.returncode == 3 and "--require-daemon" in refused.stderr
    assert not any(
        "mock_mcp.py" in arg for entry in spawn_log[baseline:] for arg in entry.argv
    )

    async with running_daemon(sandbox) as daemon:
        async with wrapped(sandbox, daemon_mode="standalone") as direct:
            assert await direct.reach_ready() == ["read_file"]
            assert len(daemon.pool) == 0
        async with wrapped(sandbox, daemon_mode="require") as pooled:
            assert await pooled.reach_ready() == ["read_file"]
            assert daemon.pool.snapshot()[0]["attachments"] == 1
        await wait_until(lambda: len(daemon.pool) == 0)
        async with wrapped(sandbox) as automatic:
            assert fallback == await transcript(automatic)
            assert daemon.pool.snapshot()[0]["attachments"] == 1
