"""GT-55 exercises shared upstreams through independent wrap sessions."""

from __future__ import annotations

import asyncio

import pytest
from conftest import (
    APPROVAL_PROFILES_YAML,
    DrongoSandbox,
    error_code,
    lock_for_wrap,
    wait_until,
    wrapped,
)
from daemon_gt_helpers import running_daemon

from drongo.runtime import RuntimeState
from drongo.storage import SQLiteWALStateStore


@pytest.mark.parametrize(
    "mode, expected_spawns",
    [("per-session", 2), ("per-workspace", 1), ("per-profile", 1), ("shared", 1)],
)
async def test_gt55_isolation_levels_spawn_counts(
    sandbox: DrongoSandbox, spawn_log: list, mode: str, expected_spawns: int
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml().replace(
            "    integrity:", f"    isolation: {mode}\n    integrity:"
        )
    )
    await lock_for_wrap(sandbox)
    baseline = len(spawn_log)

    async with (
        running_daemon(sandbox) as daemon,
        wrapped(sandbox) as first,
        wrapped(sandbox) as second,
    ):
        assert await asyncio.gather(first.reach_ready(), second.reach_ready()) == [
            ["read_file"],
            ["read_file"],
        ]
        assert len(spawn_log) - baseline == expected_spawns
        assert len(daemon.pool.snapshot()) == expected_spawns
        results = await asyncio.gather(
            first.call_tool("read_file"), second.call_tool("read_file")
        )
        assert all(result.error is None for result in results)


async def test_gt55_shared_pool_governance_isolation_and_drift_fanout(
    sandbox: DrongoSandbox,
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml().replace(
            "    integrity:", "    isolation: shared\n    integrity:"
        ),
        profiles_yaml=APPROVAL_PROFILES_YAML,
    )
    await lock_for_wrap(sandbox, tamper_page=1)
    async with (
        running_daemon(sandbox) as daemon,
        wrapped(sandbox) as first,
        wrapped(sandbox) as second,
    ):
        assert await asyncio.gather(first.reach_ready(), second.reach_ready()) == [
            ["read_file", "write_file"],
            ["read_file", "write_file"],
        ]
        assert [row["attachments"] for row in daemon.pool.snapshot()] == [2]
        calls = [
            asyncio.create_task(proxy.call_tool("write_file", {"path": name}))
            for proxy, name in ((first, "first"), (second, "second"))
        ]
        try:
            store = SQLiteWALStateStore(sandbox.state_dir)
            try:
                await wait_until(
                    lambda: len(store.list_approvals(statuses=("PENDING",))) == 2
                )
                pending = store.list_approvals(statuses=("PENDING",))
                assert {row["session_id"] for row in pending} == {
                    first.session.session_id,
                    second.session.session_id,
                }
                assert len({row["approval_id"] for row in pending}) == 2
                executions = store.list_executions()
                assert {row["session_id"] for row in executions} == {
                    row["session_id"] for row in pending
                }
                assert all(row["state"] == "PREPARED" for row in executions)
                sandbox.control("tamper")
                sandbox.control("list-changed-1")

                refusals = await asyncio.gather(*calls)
                assert all(
                    error_code(refusal) in (-32002, -32007) for refusal in refusals
                )
                await wait_until(
                    lambda: all(
                        proxy.state is RuntimeState.DRIFT_LOCKED
                        for proxy in (first, second)
                    )
                )
                assert daemon.pool.snapshot()[0]["drift_locked"]
                assert {
                    row["approval_id"]
                    for row in store.list_approvals(statuses=("CANCELLED",))
                } == {row["approval_id"] for row in pending}
            finally:
                store.close()
        finally:
            for call in calls:
                call.cancel()
            await asyncio.gather(*calls, return_exceptions=True)
        assert sandbox.recorded_requests("tools/call") == []


async def test_m14_wrap_modes_attach_or_fall_back(
    sandbox: DrongoSandbox, spawn_log: list
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file"]
    assert proxy.exit_code == 0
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


async def test_m14_reload_locks_old_pool_and_leaves_sessions_connected(
    sandbox: DrongoSandbox,
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml().replace(
            "    integrity:", "    isolation: shared\n    integrity:"
        )
    )
    await lock_for_wrap(sandbox)
    async with running_daemon(sandbox) as daemon, wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file"]
        config = sandbox.config_path.read_text()
        sandbox.config_path.write_text(
            config.replace("isolation: shared", "isolation: per-profile")
        )
        reloaded = await asyncio.to_thread(sandbox.run_process, "daemon", "reload")
        assert reloaded.returncode == 0, reloaded.stderr
        await wait_until(lambda: proxy.state is RuntimeState.DRIFT_LOCKED)
        assert error_code(await proxy.call_tool("read_file")) == -32002
        async with wrapped(sandbox) as new:
            assert await new.reach_ready() == ["read_file"]
            assert {row["isolation"] for row in daemon.pool.snapshot()} == {
                "shared",
                "per-profile",
            }
