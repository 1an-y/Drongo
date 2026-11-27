"""GT-21: no tool calls during re-verification.

In READY the upstream announces tools/list_changed and the mock holds the
re-verification's tools/list. The proxy is in REVERIFYING: a tools/call that arrives now
is answered immediately with -32007 (SERVER_NOT_READY); tools/list waits for the
re-verification and is answered once the session is READY again.
"""

from __future__ import annotations

import asyncio

from conftest import error_code, hold_tools_list, lock_for_wrap, wait_until, wrapped
from drongo.runtime import RuntimeState


async def test_gt21_tools_call_during_reverification_gets_32007(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    hold_tools_list(sandbox)
    sandbox.control("release-1")  # the startup verification runs freely

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file"]
        sandbox.control("list-changed-1")

        await wait_until(lambda: 2 in sandbox.held_tools_list(), what="the mock to hold the re-verification")
        assert proxy.state is RuntimeState.REVERIFYING
        early = await asyncio.wait_for(proxy.call_tool("read_file"), timeout=2)
        assert error_code(early) == -32007

        pending = asyncio.create_task(proxy.list_tools())
        await asyncio.sleep(0.05)  # negative check: it must wait for the re-verification
        assert not pending.done()

        sandbox.control("release-2")
        listed = await asyncio.wait_for(pending, timeout=5)
        assert [tool["name"] for tool in listed.result["tools"]] == ["read_file"]
        assert proxy.state is RuntimeState.READY
        forwarded = await proxy.call_tool("read_file")
        assert forwarded.error is None

    assert proxy.exit_code == 0
    # Only the call made after the re-verification reached the upstream.
    assert [call["params"]["name"] for call in sandbox.recorded_requests("tools/call")] == ["read_file"]
    assert [record["state"] for record in sandbox.audit_records("SERVER_NOT_READY")] == ["REVERIFYING"]
