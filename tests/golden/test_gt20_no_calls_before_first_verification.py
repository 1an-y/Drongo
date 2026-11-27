"""GT-20: no tool calls before the first verification completes.

The mock holds its first tools/list answer, so the proxy stays in VERIFYING_INITIAL.
A tools/call that arrives now is answered immediately with -32007 (SERVER_NOT_READY)
and never reaches the upstream; a tools/list that arrives now waits and is answered
from the verified snapshot once the session is READY.
"""

from __future__ import annotations

import asyncio

from conftest import error_code, hold_tools_list, lock_for_wrap, wait_until, wrapped
from drongo.runtime import RuntimeState


async def test_gt20_tools_call_during_initial_verification_gets_32007(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    hold_tools_list(sandbox)

    async with wrapped(sandbox) as proxy:
        await proxy.initialize()
        await proxy.initialized()
        await wait_until(lambda: 1 in sandbox.held_tools_list(), what="the mock to hold the first tools/list")
        assert proxy.state is RuntimeState.VERIFYING_INITIAL
        assert proxy.session is not None and proxy.session.active_verifications == 1

        # The hold cannot release by itself, so receiving these answers proves they were immediate.
        early = await asyncio.wait_for(proxy.call_tool("read_file"), timeout=2)
        not_ready = await asyncio.wait_for(proxy.call_tool("delete_file"), timeout=2)
        assert error_code(early) == -32007 and error_code(not_ready) == -32007  # not-ready precedes policy

        pending = asyncio.create_task(proxy.list_tools())
        await asyncio.sleep(0.05)  # negative check: an implementation that answers early would be done by now
        assert not pending.done()

        sandbox.control("release-1")
        listed = await asyncio.wait_for(pending, timeout=5)
        assert [tool["name"] for tool in listed.result["tools"]] == ["read_file"]
        assert "nextCursor" not in listed.result
        assert proxy.state is RuntimeState.READY
        assert proxy.unmatched == []  # every response was routed to its own request

    assert proxy.exit_code == 0
    assert sandbox.recorded_requests("tools/call") == []  # the early calls never reached the upstream
    assert [record["state"] for record in sandbox.audit_records("SERVER_NOT_READY")] == [
        "VERIFYING_INITIAL",
        "VERIFYING_INITIAL",
    ]
