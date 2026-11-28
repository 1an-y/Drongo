"""GT-67 through GT-69 exercise leases through the CLI and the live proxy."""

import asyncio
import json

import pytest
from conftest import APPROVAL_PROFILES_YAML, error_code, lock_for_wrap, wait_until, wrapped

from drongo.integrity import jcs_sha256
from drongo.storage import ApprovalRaceLostError, SQLiteWALStateStore
from drongo.storage.state import StateTransition


async def _configure(sandbox, *, mode="reverify"):
    sandbox.write_config(
        sandbox.mock_server_yaml(),
        profiles_yaml=APPROVAL_PROFILES_YAML,
        approval_timeout_ms=10000,
        on_list_changed=mode,
    )
    await lock_for_wrap(sandbox)


async def _pending(proxy, store, path):
    call = asyncio.create_task(proxy.call_tool("write_file", {"path": path}))

    def find():
        return next(
            (row for row in store.list_approvals(statuses=("PENDING",))
             if row["session_id"] == proxy.session.session_id),
            None,
        )

    try:
        await wait_until(find)
    except BaseException:
        call.cancel()
        await asyncio.gather(call, return_exceptions=True)
        raise
    return call, find()["approval_id"]


async def _grant(sandbox, proxy, store, lifetime, *, path="docs", scope="tool"):
    call, approval_id = await _pending(proxy, store, path)
    try:
        result = await sandbox.run_async(
            "approve", "allow", approval_id, "--lease", lifetime, "--lease-scope", scope,
        )
        assert result.code == 0, result.err
        assert (await asyncio.wait_for(call, timeout=5)).error is None
        return result.out.strip().rsplit(" ", 1)[-1]
    finally:
        call.cancel()
        await asyncio.gather(call, return_exceptions=True)


async def _refuse(sandbox, proxy, store, path):
    call, approval_id = await _pending(proxy, store, path)
    try:
        result = await sandbox.run_async("approve", "deny", approval_id)
        assert result.code == 0, result.err
        assert error_code(await asyncio.wait_for(call, timeout=5)) == -32006
    finally:
        call.cancel()
        await asyncio.gather(call, return_exceptions=True)


async def test_gt67_session_and_timed_leases(sandbox, spawn_log):
    await _configure(sandbox)
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        async with wrapped(sandbox) as owner, wrapped(sandbox) as peer:
            await owner.reach_ready()
            await peer.reach_ready()
            session_lease = await _grant(sandbox, owner, store, "session", scope="path_prefix")
            assert (await owner.call_tool("write_file", {"path": "docs/child"})).error is None
            await _refuse(sandbox, owner, store, "docs-other/child")
            await _refuse(sandbox, peer, store, "docs/child")
            assert error_code(await owner.call_tool("delete_file")) == -32003
            assert any(row["lease_id"] == session_lease for row in store.list_executions())
            assert any(
                row.get("lease_id") == session_lease
                for row in sandbox.audit_records("TOOL_CALL_ALLOWED")
            )

            timed_lease = await _grant(sandbox, owner, store, "2s", path="timed")
            listed = await sandbox.run_async("approve", "leases", "--json")
            assert listed.code == 0, listed.err
            assert {row["lease_id"] for row in json.loads(listed.out)} == {session_lease, timed_lease}
            assert (await peer.call_tool("write_file", {"path": "elsewhere"})).error is None
            await wait_until(
                lambda: all(row["lease_id"] != timed_lease for row in store.list_leases()),
                timeout=5,
            )
            await _refuse(sandbox, peer, store, "elsewhere")
        assert store.list_leases() == []
    finally:
        store.close()


@pytest.mark.parametrize("mode", ["strict", "reverify"])
async def test_gt68_list_changed_revokes_server_leases(sandbox, spawn_log, mode):
    await _configure(sandbox, mode=mode)
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        async with wrapped(sandbox) as proxy:
            await proxy.reach_ready()
            await _grant(sandbox, proxy, store, "session", scope="path_prefix")
            await _grant(sandbox, proxy, store, "1m", path="timed")
            assert len(store.list_leases()) == 2

            sandbox.control("list-changed-1")
            await wait_until(lambda: sandbox.audit_records("LIST_CHANGED"))
            assert store.list_leases() == []
            if mode == "strict":
                assert error_code(await proxy.call_tool("write_file")) == -32002
            else:
                await wait_until(lambda: len(sandbox.audit_records("VERIFY_OK")) == 2)
                await _refuse(sandbox, proxy, store, "docs")
    finally:
        store.close()


async def test_gt69_revoke_and_unknown_gate(sandbox, spawn_log):
    await _configure(sandbox)
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        async with wrapped(sandbox) as proxy:
            await proxy.reach_ready()
            lease_id = await _grant(sandbox, proxy, store, "session")
            args = {"path": "unknown"}
            interrupted = store.open_session("mock", profile="default", mode="live")
            execution, blocker = store.dispatch_execution(
                session_id=interrupted.session_id, server_name="mock", tool_name="write_file",
                args_jcs_sha256=jcs_sha256(args),
            )
            assert blocker is None
            store.record_transition(
                interrupted.session_id, StateTransition("STARTING", "CLOSED", "fixture", interrupted.opened_at),
                integrity_verified=False,
            )
            assert store.sweep() == [execution]
            recorded = sandbox.recorded_requests("tools/call")
            assert error_code(await proxy.call_tool("write_file", args)) == -32010
            assert sandbox.recorded_requests("tools/call") == recorded

            revoked = await sandbox.run_async("approve", "revoke", lease_id)
            assert revoked.code == 0, revoked.err
            assert store.list_leases() == []
            assert error_code(await proxy.call_tool("write_file", args)) == -32010
            await _refuse(sandbox, proxy, store, "different")

            second_lease = await _grant(sandbox, proxy, store, "session")
            [lease] = store.list_leases()
            binding = dict(
                session_id=proxy.session.session_id, server_name="mock", tool_name="write_file",
                l3_tool_hash=lease["l3_tool_hash"], path_hashes=(),
            )
            assert store.find_lease(**binding) == second_lease
            revoked = await sandbox.run_async("approve", "revoke", "--all")
            assert revoked.code == 0, revoked.err
            assert store.list_leases() == []
            before = store.list_executions()
            with pytest.raises(ApprovalRaceLostError):
                store.dispatch_execution(
                    **binding, lease_id=second_lease, args_jcs_sha256=jcs_sha256({"path": "race"}),
                )
            assert store.list_executions() == before
    finally:
        store.close()
