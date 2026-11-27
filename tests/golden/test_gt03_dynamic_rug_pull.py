"""GT-03: dynamic rug pull interception.

After the session is READY the upstream announces tools/list_changed and answers the
re-verification with tampered definitions. The proxy locks irreversibly into
DRIFT_LOCKED and every later tools/call returns -32002 (LOCK_DRIFT).
"""

from __future__ import annotations

from conftest import error_code, lock_for_wrap, wait_until, wrapped
from drongo.runtime import RuntimeState


async def test_gt03_rug_pull_locks_the_session_irreversibly(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox, tamper_page=1, tamper_text=" [rug pulled]")

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file"]
        allowed = await proxy.call_tool("read_file")
        assert allowed.error is None and allowed.result["tool"] == "read_file"

        probes_before = len(sandbox.recorded_requests("tools/list"))
        sandbox.control("tamper")
        sandbox.control("list-changed-1")

        await wait_until(lambda: proxy.state is RuntimeState.DRIFT_LOCKED, what="re-verification detects the rug pull")
        assert error_code(await proxy.call_tool("read_file")) == -32002
        assert error_code(await proxy.list_tools()) == -32002
        assert len(sandbox.recorded_requests("tools/list")) == probes_before + 1  # one full re-verification
        assert "changed 'read_file'" in sandbox.audit_records("LOCK_DRIFT")[0]["reason"]

        # Irreversible for this session: a clean list and another notification cannot recover it.
        sandbox.withdraw_control("tamper")
        sandbox.control("list-changed-2")
        await wait_until(
            lambda: sandbox.audit_records("LIST_CHANGED")[-1]["action"] == "ignored",
            what="the second list_changed being ignored",
        )
        assert proxy.state is RuntimeState.DRIFT_LOCKED
        assert len(sandbox.recorded_requests("tools/list")) == probes_before + 1  # no further probe
        assert error_code(await proxy.call_tool("read_file")) == -32002

    assert proxy.exit_code == 0
    # Exactly one tool invocation ever reached the upstream (the one made while READY).
    assert [call["params"]["name"] for call in sandbox.recorded_requests("tools/call")] == ["read_file"]
    assert [record["action"] for record in sandbox.audit_records("LIST_CHANGED")] == ["reverify", "ignored"]
    assert [record.get("method") for record in sandbox.audit_records("LOCK_DRIFT")] == [
        None, "tools/call", "tools/list", "tools/call",
    ]
