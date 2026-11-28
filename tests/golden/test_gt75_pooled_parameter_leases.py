"""GT-75 drives parameter policy and timed leases through two pooled sessions."""

import asyncio
import json

import yaml
from conftest import error_code, lock_for_wrap, wait_until, wrapped
from daemon_gt_helpers import running_daemon

from drongo.integrity import jcs_sha256
from drongo.runtime import RuntimeState
from drongo.storage import SQLiteWALStateStore
from drongo.storage.state import StateTransition


async def test_gt75_shared_workspace_lease_policy_ledger_and_redaction(sandbox, spawn_log):
    secret = "gt75 synthetic private value"
    sandbox.env["GT75_SECRET"] = secret
    sandbox.set_tools(["echo_env"])
    sandbox.write_config(sandbox.mock_server_yaml(
        extra_args=["--echo-env"], secrets={"PRIVATE_VALUE": "env:GT75_SECRET"},
    ), approval_timeout_ms=15000)
    config = yaml.safe_load(sandbox.config_path.read_text())
    config["servers"]["mock"]["isolation"] = "shared"
    profile = config["profiles"]["default"]
    profile["require_approval"] = ["mock.echo_env"]
    profile["param_rules"] = [{
        "name": "docs_only", "tool": "mock.echo_env", "argument": "path",
        "operator": "path_under", "value": "${WORKSPACE}/docs", "on_failure": "deny",
    }]
    sandbox.config_path.write_text(json.dumps(config))
    await lock_for_wrap(sandbox, tamper_page=1)
    baseline = len(spawn_log)
    store = SQLiteWALStateStore(sandbox.state_dir)
    tasks = []
    try:
        async with (
            running_daemon(sandbox) as daemon,
            wrapped(sandbox, daemon_mode="require") as first,
            wrapped(sandbox, daemon_mode="require") as second,
        ):
            assert await asyncio.gather(first.reach_ready(), second.reach_ready()) == [
                ["echo_env"], ["echo_env"],
            ]
            assert [row["attachments"] for row in daemon.pool.snapshot()] == [2]
            assert len(spawn_log) == baseline + 1

            first_approval = asyncio.create_task(first.call_tool(
                "echo_env", {"path": "docs/team"}, timeout=15,
            ))
            second_approval = asyncio.create_task(second.call_tool(
                "echo_env", {"path": "docs/another"}, timeout=15,
            ))
            tasks.extend((first_approval, second_approval))
            await wait_until(lambda: len(store.list_approvals(statuses=("PENDING",))) == 2)
            pending = {
                row["session_id"]: row for row in store.list_approvals(statuses=("PENDING",))
            }
            assert set(pending) == {first.session.session_id, second.session.session_id}
            assert all(row["args_preview_redacted"] == "[REDACTED]" for row in pending.values())

            allowed = await sandbox.run_async(
                "approve", "allow", pending[first.session.session_id]["approval_id"],
                "--lease", "1m", "--lease-scope", "path_prefix",
            )
            assert allowed.code == 0, allowed.err
            [lease] = store.list_leases()
            lease_id = lease["lease_id"]
            assert (await first_approval).error is None
            assert not second_approval.done()
            refused = await sandbox.run_async(
                "approve", "deny", pending[second.session.session_id]["approval_id"],
            )
            assert refused.code == 0, refused.err
            assert error_code(await second_approval) == -32006

            # Seed an unresolved dispatch inside the leased prefix using the
            # normal ledger transitions for an interrupted session.
            interrupted = store.open_session("mock", profile="default", mode="live")
            blocked_args = {"path": "docs/team/gt75-unknown"}
            exec_id, blocker = store.dispatch_execution(
                session_id=interrupted.session_id, server_name="mock", tool_name="echo_env",
                args_jcs_sha256=jcs_sha256(blocked_args),
            )
            assert blocker is None
            store.record_transition(
                interrupted.session_id,
                StateTransition("STARTING", "CLOSED", "fixture", interrupted.opened_at),
                integrity_verified=False,
            )
            assert store.sweep() == [exec_id]
            responses = await asyncio.gather(
                first.call_tool("echo_env", {"path": "docs/team/gt75-first"}),
                second.call_tool("echo_env", {"path": "docs/team/gt75-second"}),
                first.call_tool("echo_env", {"path": "docs/team/../../gt75-denied"}),
                second.call_tool("echo_env", blocked_args),
            )
            for response in responses[:2]:
                assert response.error is None
                assert response.result["env"]["PRIVATE_VALUE"] == "[REDACTED:SECRET:PRIVATE_VALUE]"
                assert secret not in repr(response.raw)
            assert [error_code(response) for response in responses[2:]] == [-32003, -32010]
            assert responses[-1].error["data"]["exec_id"] == exec_id

            executions = [row for row in store.list_executions() if row["lease_id"] == lease_id]
            assert {row["session_id"] for row in executions} == set(pending)
            assert len(executions) == 2 and all(row["state"] == "COMPLETED" for row in executions)
            audit = [row for row in sandbox.audit_records("TOOL_CALL_ALLOWED")
                     if row.get("lease_id") == lease_id]
            assert {row["session"] for row in audit} == set(pending)
            assert {row["matched_rule"] for row in sandbox.audit_records("PARAM_RULE_MATCHED")} == {
                "docs_only",
            }
            assert len(sandbox.recorded_requests("tools/call")) == 3

            sandbox.control("tamper")
            sandbox.control("list-changed-1")
            await wait_until(lambda: first.state is second.state is RuntimeState.DRIFT_LOCKED)
            assert store.list_leases() == []
            assert error_code(await second.call_tool("echo_env", {"path": "docs/team"})) == -32002
            for path in sandbox.state_dir.iterdir():
                if path.is_file() and not path.is_socket():
                    data = path.read_bytes()
                    assert secret.encode() not in data
                    assert not any(
                        parameter in data for parameter in
                        (b"gt75-first", b"gt75-second", b"gt75-denied", b"gt75-unknown", b"docs/another")
                    )
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        store.close()
