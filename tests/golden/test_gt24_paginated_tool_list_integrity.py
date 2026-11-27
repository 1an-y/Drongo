"""GT-24: paginated tool list integrity.

The upstream returns tools over 3 pages via nextCursor. The probe traverses every page,
and a description tampered on page 3 is pinpointed as an L3 drift of exactly that tool.
The second half exercises the wrap proxy: its startup verification and its
list_changed re-verification both traverse all 3 pages and catch a page-3 rug pull.
"""

from __future__ import annotations

import pytest

from conftest import DrongoSandbox, error_code, lock_for_wrap, wait_until, wrapped
from drongo.runtime import RuntimeState

TOOLS = ["read_file", "write_file", "append_file", "delete_file", "move_file", "chmod_file"]
# 6 tools over 3 pages = 2 tools per page; the mock tampers the first tool of a page.
FIRST_TOOL_OF_PAGE = {1: "read_file", 2: "append_file", 3: "move_file"}

ALL_TOOLS_PROFILE = """  default:
    description: "Every tool the mock exposes"
    servers: ["mock"]
    allow: ["mock.*"]
    deny: []
"""


def _lock_three_pages(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    sandbox.set_tools(TOOLS)
    sandbox.set_behavior(pages=3)
    sandbox.clear_record()
    locked = sandbox.run("lock", "--trust-new")
    assert locked.code == 0, locked.err
    assert "L3 tools: 6 locked across 3 page(s)" in locked.out


def test_gt24_probe_traverses_all_three_pages_when_locking(sandbox: DrongoSandbox) -> None:
    _lock_three_pages(sandbox)

    requests = sandbox.recorded_requests("tools/list")
    assert [request.get("params", {}).get("cursor") for request in requests] == [None, "1", "2"]
    assert list(sandbox.lock_json()["servers"]["mock"]["l3_tools"]) == sorted(TOOLS)


@pytest.mark.parametrize("page, tampered", sorted(FIRST_TOOL_OF_PAGE.items()))
def test_gt24_tampered_page_is_traversed_and_pinpointed(
    sandbox: DrongoSandbox, page: int, tampered: str
) -> None:
    _lock_three_pages(sandbox)

    sandbox.set_behavior(pages=3, tamper_page=page)
    sandbox.clear_record()
    drifted = sandbox.run("verify")

    assert drifted.code == 2
    assert "L3 tools: DRIFT" in drifted.out
    assert f"changed '{tampered}'" in drifted.out
    assert "added [" not in drifted.out and "removed [" not in drifted.out
    for untouched in set(TOOLS) - {tampered}:
        assert f"changed '{untouched}'" not in drifted.out
    # The traversal still read all three pages before deciding.
    assert len(sandbox.recorded_requests("tools/list")) == 3

    sandbox.set_behavior(pages=3)
    assert sandbox.run("verify").code == 0


async def test_gt24_proxy_traverses_every_page_and_catches_a_page_3_rug_pull(sandbox, spawn_log) -> None:
    sandbox.set_tools(TOOLS)
    sandbox.write_config(sandbox.mock_server_yaml(), profiles_yaml=ALL_TOOLS_PROFILE)
    await lock_for_wrap(sandbox, pages=3, tamper_page=3, tamper_text=" [page-3 rug pull]")

    async with wrapped(sandbox) as proxy:
        # Startup verification: 3 pages are collapsed into one cursor-free filtered page.
        assert await proxy.reach_ready() == sorted(TOOLS)
        probes_before = len(sandbox.recorded_requests("tools/list"))  # 3 (lock) + 3 (startup)
        allowed = await proxy.call_tool("move_file")
        assert allowed.error is None and allowed.result["tool"] == "move_file"

        # Rug pull on page 3 only: the re-verification must read past pages 1 and 2 to see it.
        sandbox.control("tamper")
        sandbox.control("list-changed-1")
        await wait_until(lambda: proxy.state is RuntimeState.DRIFT_LOCKED, what="the page-3 rug pull to be detected")

        assert len(sandbox.recorded_requests("tools/list")) == probes_before + 3  # every page was read
        cursors = [call.get("params", {}).get("cursor") for call in sandbox.recorded_requests("tools/list")[-3:]]
        assert cursors == [None, "1", "2"]
        reason = sandbox.audit_records("LOCK_DRIFT")[0]["reason"]
        assert "changed 'move_file'" in reason
        for untouched in set(TOOLS) - {"move_file"}:
            assert f"changed '{untouched}'" not in reason
        assert error_code(await proxy.list_tools()) == -32002
        assert error_code(await proxy.call_tool("read_file")) == -32002

    assert proxy.exit_code == 0
    assert [call["params"]["name"] for call in sandbox.recorded_requests("tools/call")] == ["move_file"]
