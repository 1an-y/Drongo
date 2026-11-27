"""GT-02: silent poisoning interception.

The upstream appends U+200B to a locked tool's description. The wrap proxy's startup
verification detects the L3 drift, blocks every call with -32002 (LOCK_DRIFT), and
records the interception in the audit log.
"""

from __future__ import annotations

from conftest import error_code, lock_for_wrap, wrapped
from drongo.runtime import RuntimeState


async def test_gt02_silent_poisoning_is_blocked_with_32002_and_audited(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)  # clean baseline: 3 tools

    # Only the upstream's output changes: U+200B is appended to read_file's description.
    sandbox.set_behavior(inject_invisible="zwsp")

    async with wrapped(sandbox) as proxy:
        await proxy.initialize()
        await proxy.initialized()

        listed = await proxy.list_tools()  # waited for the startup verification
        assert error_code(listed) == -32002
        assert error_code(await proxy.call_tool("read_file")) == -32002
        assert error_code(await proxy.call_tool("write_file")) == -32002  # drift precedes policy
        assert error_code(await proxy.list_tools()) == -32002
        assert proxy.state is RuntimeState.DRIFT_LOCKED
        assert proxy.session is not None and not proxy.session.runtime.can_forward

    assert proxy.exit_code == 0  # a locked session still closes cleanly with the client
    assert sandbox.recorded_requests("tools/call") == []  # the poisoned tool was never invoked
    assert len(sandbox.recorded_requests("tools/list")) == 2  # lock probe + startup verification only

    drift = sandbox.audit_records("LOCK_DRIFT")
    assert "changed 'read_file'" in drift[0]["reason"]  # session-level record names the tool
    assert drift[0]["outcome"] == "DENIED" and drift[0]["code"] == -32002
    # The state moves before the audit write, so a failed write can never leave the session unlocked.
    assert drift[0]["state"] == "DRIFT_LOCKED"
    assert [record.get("method") for record in drift[1:]] == ["tools/list", "tools/call", "tools/call", "tools/list"]
    assert "VERIFY_OK" not in [record["event"] for record in sandbox.audit_records()]
