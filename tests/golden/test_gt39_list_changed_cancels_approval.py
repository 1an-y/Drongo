"""GT-39: a list_changed cancels the pending approval and blocks the forward
(SPEC-v0.2 §10.3).

A call hanging on its one-shot approval is voided the moment the session leaves READY:
`reverify` mode answers -32007, `strict` mode answers -32002. A late human `allow` loses
(the slot is CANCELLED), and the upstream never hears about the call.
"""

from __future__ import annotations

import asyncio

import pytest
from conftest import APPROVAL_PROFILES_YAML, DrongoSandbox, error_code, lock_for_wrap, wrapped

from drongo.storage import SQLiteWALStateStore


async def _pending_call_and_approval(sandbox: DrongoSandbox, proxy) -> tuple[asyncio.Task, str]:
    call = asyncio.create_task(proxy.call_tool("write_file"))
    for _ in range(200):
        store = SQLiteWALStateStore(sandbox.state_dir)
        try:
            pending = store.list_approvals(statuses=("PENDING",))
        finally:
            store.close()
        if pending:
            return call, pending[0]["approval_id"]
        await asyncio.sleep(0.01)
    raise AssertionError("no PENDING approval appeared")


def _approval_status(sandbox: DrongoSandbox, approval_id: str) -> str:
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        return store.get_approval(approval_id)["status"]
    finally:
        store.close()


@pytest.mark.parametrize("mode, expected_code", [("reverify", -32007), ("strict", -32002)])
async def test_gt39_list_changed_voids_the_pending_approval(
    sandbox: DrongoSandbox, spawn_log: list, mode: str, expected_code: int
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(),
        profiles_yaml=APPROVAL_PROFILES_YAML,
        approval_timeout_ms=5000,
        on_list_changed=mode,
    )
    await lock_for_wrap(sandbox)

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file", "write_file"]
        call, approval_id = await _pending_call_and_approval(sandbox, proxy)

        sandbox.control("list-changed-1")
        refusal = await asyncio.wait_for(call, timeout=10.0)

        assert error_code(refusal) == expected_code
        assert _approval_status(sandbox, approval_id) == "CANCELLED"

        # A late human decision loses: the slot is CANCELLED, not decided.
        late = await asyncio.wait_for(
            asyncio.to_thread(sandbox.run_process, "approve", "allow", approval_id, "--reason", "late"),
            timeout=20,
        )
        assert late.returncode == 1 and "is 'CANCELLED'" in late.stderr

    assert proxy.exit_code == 0
    assert sandbox.recorded_requests("tools/call") == []  # never forwarded, zero times
    refusals = sandbox.audit_records("APPROVAL_DENIED")
    assert [record["reason"] for record in refusals] == ["reverify" if mode == "reverify" else "drift_locked"]
