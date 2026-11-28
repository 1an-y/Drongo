"""GT-57 exercises progressive discovery against a fully verified upstream."""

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
from daemon_gt_helpers import lock_json_of, running_daemon

from drongo.integrity import jcs_sha256
from drongo.policy.discovery import DESCRIBE, SEARCH
from drongo.runtime import RuntimeState
from drongo.storage import SQLiteWALStateStore


def progressive_profiles(*, allow_meta=True, require_meta=False) -> str:
    profiles = APPROVAL_PROFILES_YAML.replace(
        '    allow: ["mock.read_*"]',
        '    discovery_mode: progressive\n    allow: ["mock.read_*"'
        + (', "drongo.*"]' if allow_meta else "]"),
    )
    if require_meta:
        profiles = profiles.replace(
            '["mock.write_*"]', '["mock.write_*", "drongo.drongo_search_tools"]'
        )
    return profiles


@pytest.mark.parametrize("pooled", [False, True])
async def test_gt57_progressive_preserves_verified_l3_and_drift(
    sandbox: DrongoSandbox, pooled: bool
) -> None:
    from contextlib import nullcontext

    sandbox.write_config(
        sandbox.mock_server_yaml(), profiles_yaml=progressive_profiles()
    )
    await lock_for_wrap(sandbox, tamper_page=2, pages=3)
    lock = lock_json_of(sandbox)["servers"]["mock"]["l3_tools"]
    daemon = running_daemon(sandbox) if pooled else nullcontext()
    async with daemon, wrapped(sandbox) as proxy:
        assert set(await proxy.reach_ready()) == {SEARCH, DESCRIBE}
        searched = await proxy.call_tool(SEARCH, {"query": "file"})
        assert {
            item["name"] for item in searched.result["structuredContent"]["tools"]
        } == {
            "read_file",
            "write_file",
        }
        limit = await proxy.call_tool(SEARCH, {"query": "", "limit": 1})
        assert len(limit.result["structuredContent"]["tools"]) == 1
        assert (
            error_code(await proxy.call_tool(SEARCH, {"query": "", "limit": True}))
            == -32602
        )
        described = await proxy.call_tool(DESCRIBE, {"name": "read_file"})
        assert jcs_sha256(described.result["structuredContent"]) == lock["read_file"]
        assert (
            error_code(await proxy.call_tool(DESCRIBE, {"name": "delete_file"}))
            == -32004
        )
        assert (await proxy.call_tool("read_file")).error is None
        assert error_code(await proxy.call_tool("delete_file")) == -32003
        assert sandbox.audit_records("VERIFY_OK")[-1]["pages"] == 3
        assert not any(
            request["params"]["name"] in {SEARCH, DESCRIBE}
            for request in sandbox.recorded_requests("tools/call")
        )
        sandbox.control("tamper")
        sandbox.control("list-changed-1")
        await wait_until(lambda: proxy.state is RuntimeState.DRIFT_LOCKED)
        assert error_code(await proxy.call_tool(SEARCH, {"query": ""})) == -32002
        assert (
            error_code(await proxy.call_tool(DESCRIBE, {"name": "read_file"})) == -32002
        )


async def test_gt57_virtual_tools_require_explicit_permission(
    sandbox: DrongoSandbox,
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(), profiles_yaml=progressive_profiles(allow_meta=False)
    )
    await lock_for_wrap(sandbox)
    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == []
        assert error_code(await proxy.call_tool(SEARCH, {"query": ""})) == -32003
        assert sandbox.audit_records("POLICY_DENIED")[-1]["reason"] == "default_deny"
        assert (await proxy.call_tool("read_file")).error is None


async def test_gt57_upstream_reserved_name_locks_progressive_session(
    sandbox: DrongoSandbox,
) -> None:
    sandbox.set_tools(["read_file", SEARCH])
    sandbox.write_config(
        sandbox.mock_server_yaml(), profiles_yaml=progressive_profiles()
    )
    await lock_for_wrap(sandbox)
    async with wrapped(sandbox) as proxy:
        assert (await proxy.initialize()).error is None
        await proxy.initialized()
        assert error_code(await proxy.list_tools()) == -32002


async def test_gt57_virtual_tool_can_require_approval(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(),
        profiles_yaml=progressive_profiles(require_meta=True),
    )
    await lock_for_wrap(sandbox)
    async with wrapped(sandbox) as proxy:
        assert SEARCH in await proxy.reach_ready()
        request = asyncio.create_task(proxy.call_tool(SEARCH, {"query": "file"}))
        store = SQLiteWALStateStore(sandbox.state_dir)
        try:
            await wait_until(lambda: store.list_approvals(statuses=("PENDING",)))
            [pending] = store.list_approvals(statuses=("PENDING",))
            allowed = sandbox.run(
                "approve", "allow", pending["approval_id"], "--reason", "fixture"
            )
            assert allowed.code == 0, allowed.err
            assert (await request).result["structuredContent"]["tools"]
            assert store.get_approval(pending["approval_id"])["status"] == "CONSUMED"
            assert sandbox.recorded_requests("tools/call") == []
        finally:
            request.cancel()
            await asyncio.gather(request, return_exceptions=True)
            store.close()
