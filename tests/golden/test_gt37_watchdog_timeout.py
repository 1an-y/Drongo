"""GT-37: the watchdog denies an unanswered approval (SPEC-v0.2 §10.3).

A `require_approval` call with nobody approving: within `approval_timeout_ms + 1500ms`
the client gets -32006 with `data.reason = "APPROVAL_TIMEOUT"`, the upstream never hears
about the call, and meanwhile `ping`, `tools/list` and an allowed call are all served.
"""

from __future__ import annotations

import asyncio
import time

import pytest
from conftest import APPROVAL_PROFILES_YAML, DrongoSandbox, error_code, lock_for_wrap, wrapped


async def test_gt37_watchdog_timeout_denies_without_blocking_the_session(
    sandbox: DrongoSandbox, spawn_log: list
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(),
        profiles_yaml=APPROVAL_PROFILES_YAML,
        approval_timeout_ms=300,
    )
    await lock_for_wrap(sandbox)

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file", "write_file"]

        started = time.monotonic()
        pending_call = asyncio.create_task(proxy.call_tool("write_file"))
        # Everything else keeps working while the approval is pending.
        pong = await asyncio.wait_for(proxy.request("ping"), timeout=2.0)
        listing = await asyncio.wait_for(proxy.list_tools(), timeout=2.0)
        still_allowed = await asyncio.wait_for(proxy.call_tool("read_file"), timeout=2.0)
        refusal = await asyncio.wait_for(pending_call, timeout=4.0)
        elapsed_ms = (time.monotonic() - started) * 1000

        assert error_code(refusal) == -32006
        assert refusal.raw["error"]["data"]["reason"] == "APPROVAL_TIMEOUT"
        assert refusal.raw["error"]["data"]["approval_id"]
        assert error_code(pong) is None  # ping answered while the call waited
        assert [tool["name"] for tool in listing.result["tools"]] == ["read_file", "write_file"]
        assert still_allowed.error is None and still_allowed.result["tool"] == "read_file"
        assert elapsed_ms < 300 + 1500

    assert proxy.exit_code == 0
    # The refused call never reached the upstream; the allowed one did.
    assert [call["params"]["name"] for call in sandbox.recorded_requests("tools/call")] == ["read_file"]
    refusals = sandbox.audit_records("APPROVAL_DENIED")
    assert [record["reason"] for record in refusals] == ["watchdog_timeout"]
    assert sandbox.audit_records("APPROVAL_CREATED")[0]["tool"] == "write_file"


@pytest.mark.parametrize("value", ["0", "-1", '"soon"'])
def test_gt37_approval_timeout_stays_a_strict_positive_integer(sandbox: DrongoSandbox, value: str) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(),
        profiles_yaml=APPROVAL_PROFILES_YAML,
        approval_timeout_ms=300,
    )
    text = sandbox.config_path.read_text(encoding="utf-8").replace(
        "  approval_timeout_ms: 300", f"  approval_timeout_ms: {value}"
    )
    sandbox.config_path.write_text(text, encoding="utf-8")

    result = sandbox.run("trust", "server", "mock")  # loads the config strictly

    assert result.code == 3 and "approval_timeout_ms" in result.err
