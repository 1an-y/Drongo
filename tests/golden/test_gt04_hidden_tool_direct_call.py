"""GT-04: hidden tool direct-call protection.

The client skips tools/list and calls tools directly. The proxy checks policy first
(-32003, without revealing whether the tool exists), then membership in the locked L3
manifest (-32004). Blocked calls never reach the upstream: its tools/call count is 0
for every rejected name.
"""

from __future__ import annotations

from conftest import error_code, lock_for_wrap, wait_until, wrapped
from drongo.runtime import RuntimeState


async def test_gt04_hidden_tool_direct_calls_are_denied_before_reaching_the_upstream(sandbox, spawn_log) -> None:
    sandbox.set_tools(["read_file"])
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)  # locked manifest: read_file only

    async with wrapped(sandbox, profile="coding") as proxy:  # allows read_* and write_*, denies delete_*
        await proxy.initialize()
        await proxy.initialized()
        await wait_until(lambda: proxy.state is RuntimeState.READY, what="startup verification")
        # The client never issued a tools/list.

        manifest_miss = await proxy.call_tool("write_file")  # policy allows, L3 manifest does not have it
        hidden = await proxy.call_tool("delete_file")  # policy denies (explicit deny rule)
        unknown = await proxy.call_tool("no_such_tool")  # denied by the built-in default deny
        allowed = await proxy.call_tool("read_file")

        assert error_code(manifest_miss) == -32004
        assert error_code(hidden) == -32003
        assert error_code(unknown) == -32003
        assert hidden.raw["error"] == unknown.raw["error"]  # a hidden tool does not reveal its existence
        assert allowed.error is None and allowed.result["tool"] == "read_file"

    assert proxy.exit_code == 0
    assert [call["params"]["name"] for call in sandbox.recorded_requests("tools/call")] == ["read_file"]
    assert sandbox.audit_records("UNKNOWN_TOOL")[0]["tool"] == "write_file"
    assert [record["reason"] for record in sandbox.audit_records("POLICY_DENIED")] == ["explicit_deny", "default_deny"]


async def test_gt04_policy_order_follows_the_effective_profile(sandbox, spawn_log) -> None:
    sandbox.set_tools(["read_file"])
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)

    async with wrapped(sandbox) as proxy:  # default profile: read_* only
        assert await proxy.reach_ready() == ["read_file"]
        # Same tool as the -32004 case above, but here policy already denies it.
        assert error_code(await proxy.call_tool("write_file")) == -32003
        assert sandbox.audit_records("UNKNOWN_TOOL") == []

    assert proxy.exit_code == 0
    assert sandbox.recorded_requests("tools/call") == []
