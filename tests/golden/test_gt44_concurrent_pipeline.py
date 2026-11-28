"""GT-44: the full governance pipeline under concurrency (SPEC-v0.2 §10.4).

One live session fires a mixed batch concurrently: ALLOW calls (some blocked by a
pre-seeded UNKNOWN, some forwarded), a REQUIRE_APPROVAL call answered by a real
`drongo approve allow` process, and an echo whose response carries injected secrets.
Every call gets exactly one terminal response, every forward reaches the upstream
exactly once, the ledger ends with no PENDING/DISPATCHED rows, and neither the registry
nor the event loop leaks IDs or tasks.
"""

from __future__ import annotations

import asyncio
import json

from conftest import DrongoSandbox, error_code, lock_for_wrap, wait_until, wrapped

from drongo.storage import SQLiteWALStateStore

SECRET = "gt44 concurrent Secret!@# 42"


def _configured(sandbox: DrongoSandbox) -> None:
    sandbox.set_tools(["read_file", "write_file", "echo_env"])
    sandbox.write_config(
        sandbox.mock_server_yaml(
            extra_args=["--echo-env"],
            secrets={"SECRET_VALUE": "env:GT44_SECRET"},
            env_allowlist=("PATH", "GT44_SECRET"),
        ),
        profiles_yaml=(
            '  default:\n    description: "mixed"\n    servers: ["mock"]\n'
            '    allow: ["mock.read_*", "mock.echo_env"]\n    deny: []\n'
            '    require_approval: ["mock.write_*"]\n'
        ),
    )
    sandbox.env["GT44_SECRET"] = SECRET


def _ledger_states(sandbox: DrongoSandbox) -> list[str]:
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        return [record["state"] for record in store.list_executions()]
    finally:
        store.close()


def _seed_unknown(sandbox: DrongoSandbox) -> None:
    """A dispatch left behind by a session that has since closed: the wrap's startup
    sweep turns it into UNKNOWN (SPEC-v0.2 §6.3)."""
    import hashlib

    import rfc8785

    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        session = store.open_session("mock", profile="default", mode="live").session_id
        digest = f"sha256:{hashlib.sha256(rfc8785.dumps({})).hexdigest()}"
        store.record_direct_dispatch(
            "seeded", session_id=session, server_name="mock", tool_name="read_file",
            args_jcs_sha256=digest,
        )
        from drongo.storage.state import StateTransition

        store.record_transition(
            session,
            StateTransition("STARTING", "CLOSED", "gone", "2026-06-01T00:00:00.000000Z"),
            integrity_verified=False,
        )
    finally:
        store.close()


async def test_gt44_concurrent_pipeline_stays_consistent(sandbox: DrongoSandbox, spawn_log: list) -> None:
    _configured(sandbox)
    await lock_for_wrap(sandbox)
    _seed_unknown(sandbox)

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["echo_env", "read_file", "write_file"]

        blocked_a = asyncio.create_task(proxy.call_tool("read_file"))
        blocked_b = asyncio.create_task(proxy.call_tool("read_file"))
        forwarded_a = asyncio.create_task(proxy.call_tool("read_file", {"path": "/tmp/a"}))
        echoed = asyncio.create_task(proxy.call_tool("echo_env"))
        gated = asyncio.create_task(proxy.call_tool("write_file", {"path": "/tmp/w"}))

        # The approval for the gated call lands while everything else is in flight.
        approval_id = ""
        for _ in range(200):
            store = SQLiteWALStateStore(sandbox.state_dir)
            try:
                pending = store.list_approvals(statuses=("PENDING",))
                if pending:
                    approval_id = pending[0]["approval_id"]
                    break
            finally:
                store.close()
            await asyncio.sleep(0.01)
        assert approval_id, "no approval appeared"
        allowed = await asyncio.wait_for(
            asyncio.to_thread(sandbox.run_process, "approve", "allow", approval_id, "--reason", "ok"),
            timeout=30,
        )
        assert allowed.returncode == 0, allowed.stderr

        results = await asyncio.gather(blocked_a, blocked_b, forwarded_a, echoed, gated)

        blocked_a_r, blocked_b_r, forwarded_a_r, echoed_r, gated_r = results
        assert error_code(blocked_a_r) == -32010 and error_code(blocked_b_r) == -32010
        assert blocked_a_r.raw["error"]["data"]["exec_id"] == "seeded"
        assert blocked_b_r.raw["error"]["data"]["exec_id"] == "seeded"
        assert forwarded_a_r.error is None and gated_r.error is None
        assert echoed_r.error is None and SECRET not in repr(echoed_r.raw["result"])
        assert "[REDACTED:SECRET:SECRET_VALUE]" in repr(echoed_r.raw["result"])

        await wait_until(
            lambda: proxy.bridge.registry.in_flight_client_count == 0
            and proxy.bridge.registry.in_flight_internal_count == 0,
            what="the registry to drain",
        )
        pending = [
            record
            for record in SQLiteWALStateStore(sandbox.state_dir).list_approvals()
            if record["status"] == "PENDING"
        ]
        assert pending == []

        # The dispatch ledger's waiters are all gone: nothing is stuck mid-pipeline.
        assert proxy.session._inflight == {}

    assert proxy.exit_code == 0
    # After the session closed, no bridge or runtime task may survive it.
    leaking_tasks = [
        task for task in asyncio.all_tasks() if task.get_name().startswith("drongo-")
    ]
    assert leaking_tasks == []
    upstream = [call["params"]["name"] for call in sandbox.recorded_requests("tools/call")]
    assert sorted(upstream) == ["echo_env", "read_file", "write_file"]  # exactly three forwards
    states = _ledger_states(sandbox)
    assert states.count("COMPLETED") == 3
    assert states.count("UNKNOWN") == 1  # the seeded record, still awaiting its human
    assert states.count("PENDING") == 0 and states.count("DISPATCHED") == 0
    audit_text = sandbox.audit_path.read_text(encoding="utf-8")
    assert SECRET not in audit_text
    assert len(sandbox.audit_records("EGRESS_REDACTED")) == 1
