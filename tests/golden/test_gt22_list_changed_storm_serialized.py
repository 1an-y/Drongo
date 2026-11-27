"""GT-22: consecutive list_changed notifications are serialized.

Three back-to-back notifications arrive while the proxy is READY. The first starts a
re-verification; the other two only set reverify_dirty. The mock holds each
re-verification so the test can observe that exactly one probe is ever in flight and
that exactly one further (dirty) pass runs, after which the session converges to READY
with no request IDs or tasks left behind.
"""

from __future__ import annotations

from conftest import hold_tools_list, lock_for_wrap, wait_until, wrapped
from drongo.runtime import RuntimeState


def _probes(sandbox) -> int:
    return len(sandbox.recorded_requests("tools/list"))


async def test_gt22_list_changed_storm_is_serialized_through_reverify_dirty(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    hold_tools_list(sandbox, burst=3)
    sandbox.control("release-1")

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file"]
        probes_before = _probes(sandbox)
        session = proxy.session
        assert session is not None

        sandbox.control("list-changed-1")  # the mock emits three notifications back-to-back

        await wait_until(lambda: 2 in sandbox.held_tools_list(), what="the first re-verification to be held")
        await wait_until(
            lambda: [record["action"] for record in sandbox.audit_records("LIST_CHANGED")] == ["reverify", "dirty", "dirty"],
            what="the storm to be folded into reverify_dirty",
        )
        assert proxy.state is RuntimeState.REVERIFYING
        assert session.active_verifications == 1  # never a concurrent probe
        assert session.runtime.reverify_dirty is True
        assert _probes(sandbox) == probes_before + 1

        sandbox.control("release-2")
        await wait_until(lambda: 3 in sandbox.held_tools_list(), what="the single serial dirty pass")
        assert proxy.state is RuntimeState.REVERIFYING
        assert session.active_verifications == 1
        assert session.runtime.reverify_dirty is False
        assert _probes(sandbox) == probes_before + 2

        sandbox.control("release-3")
        await wait_until(lambda: proxy.state is RuntimeState.READY, what="the storm to converge")
        assert _probes(sandbox) == probes_before + 2  # 3 notifications -> 2 passes, not 3
        assert session.active_verifications == 0 and session.probes_in_flight == 0
        assert proxy.bridge is not None
        assert proxy.bridge.in_flight_internal_requests == 0  # no request ID left registered
        assert proxy.bridge.in_flight_deferred_answers == 0  # no task left behind
        assert proxy.unmatched == []
        assert sandbox.audit_records("VERIFY_OK")[-1]["passes"] == 2
        # The session is fully usable again.
        listed = await proxy.list_tools()
        assert [tool["name"] for tool in listed.result["tools"]] == ["read_file"]

    assert proxy.exit_code == 0
