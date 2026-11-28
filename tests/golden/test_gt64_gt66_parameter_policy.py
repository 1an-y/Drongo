"""M18 runtime and pure policy acceptance."""

import asyncio
import json

import pytest
import yaml
from conftest import error_code, lock_for_wrap, wait_until, wrapped

from drongo.policy import DecisionAction, EffectivePolicy, ProfilePolicy, evaluate_call
from drongo.policy.parameters import ParamRule
from drongo.storage import SQLiteWALStateStore


def path_rule(name, value, on_failure="deny"):
    return dict(name=name, tool="mock.read_file", argument="path",
                operator="path_under", value=value, on_failure=on_failure)


def configure(sandbox, rules, workspace_rules=()):
    sandbox.write_config(sandbox.mock_server_yaml())
    config = yaml.safe_load(sandbox.config_path.read_text())
    config["profiles"]["default"]["param_rules"] = rules
    sandbox.config_path.write_text(json.dumps(config))
    if workspace_rules:
        (sandbox.root / ".drongo.yaml").write_text(json.dumps({
            "schema_version": "0.1", "extra_param_rules": workspace_rules,
        }))


@pytest.mark.parametrize("path", ["docs/../../out", "docs/a\x00b", "docs/..\\out", "documents/a"])
async def test_gt64_refuses_bad_or_outside_path(sandbox, monkeypatch, path):
    monkeypatch.chdir(sandbox.root)
    configure(sandbox, [path_rule("docs_only", "${WORKSPACE}/docs")])
    await lock_for_wrap(sandbox)
    async with wrapped(sandbox) as client:
        assert await client.reach_ready() == ["read_file"]
        assert error_code(await client.call_tool("read_file", {"path": path})) == -32003
        assert (await client.call_tool("read_file", {"path": "./docs//ok.txt"})).error is None
    assert len(sandbox.recorded_requests("tools/call")) == 1


@pytest.mark.parametrize("operator,value,argument,expected", [
    ("host_in", ("example.test",), {"target": "https://EXAMPLE.test.:443/path"}, DecisionAction.ALLOW),
    ("host_in", ("example.test",), {"target": "example.test.evil.test"}, DecisionAction.REQUIRE_APPROVAL),
    ("host_in", ("example.test",), {}, DecisionAction.DENY),
    ("host_in", ("example.test",), {"target": ["example.test"]}, DecisionAction.DENY),
    ("host_not_in", ("example.test",), {"target": "https://example.test@elsewhere.test"}, DecisionAction.DENY),
    ("host_not_in", ("example.test",), {"target": "https://other.test"}, DecisionAction.ALLOW),
    ("equals", 1, {"target": True}, DecisionAction.DENY),
    ("equals", 1, {"target": 1.0}, DecisionAction.ALLOW),
    ("in", ("a", "b"), {"target": "a"}, DecisionAction.ALLOW),
    ("not_in", (0,), {"target": False}, DecisionAction.DENY),
    ("glob", "*.txt", {"target": "doc.txt"}, DecisionAction.ALLOW),
    ("max_length", 2, {"target": ["a", "b", "c"]}, DecisionAction.REQUIRE_APPROVAL),
])
def test_gt65_host_and_argument_assertions_fail_closed(operator, value, argument, expected):
    rule = ParamRule("constraint", "mock.*", ("target",), operator, value, "require_approval")
    profile = ProfilePolicy("default", frozenset({"mock"}), ("mock.*",), (), param_rules=(rule,))
    result, governed, rules = evaluate_call(EffectivePolicy(profile), "mock", "read_file", argument, "/work")
    assert result.action is expected and governed
    assert rules == (() if expected is DecisionAction.ALLOW else ("constraint",))


async def test_gt66_combines_constraints_and_keeps_parameters_out_of_storage(sandbox, monkeypatch):
    monkeypatch.chdir(sandbox.root)
    configure(
        sandbox, [path_rule("user_docs", "${WORKSPACE}/docs", "require_approval")],
        [path_rule("workspace_open", "${WORKSPACE}/open")],
    )
    await lock_for_wrap(sandbox)
    denied = "outside/never_store_this_denied.txt"
    gated = "open/never_store_this_pending.txt"
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        async with wrapped(sandbox) as client:
            await client.reach_ready()
            assert error_code(await client.call_tool("read_file", {"path": denied})) == -32003
            call = asyncio.create_task(client.call_tool("read_file", {"path": gated}))
            try:
                await wait_until(lambda: store.list_approvals(statuses=("PENDING",)))
                record, = store.list_approvals(statuses=("PENDING",))
                assert record["args_preview_redacted"] == "[REDACTED]"
                assert store.decide_approval(record["approval_id"], status="DENIED", decided_by="test")
                assert error_code(await call) == -32006
            finally:
                if not call.done():
                    call.cancel()
                    await asyncio.gather(call, return_exceptions=True)
        events = sandbox.audit_records("PARAM_RULE_MATCHED")
        assert {event["matched_rule"] for event in events} == {"user_docs", "workspace_open"}
        for path in sandbox.state_dir.glob("*"):
            if path.is_file():
                payload = path.read_bytes()
                assert denied.encode() not in payload and gated.encode() not in payload
    finally:
        store.close()
    assert sandbox.recorded_requests("tools/call") == []
