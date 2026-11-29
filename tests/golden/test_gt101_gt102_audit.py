"""Audit projections and aggregates through the published CLI."""

import json

from drongo.storage import AuditSink


def test_gt101_tail_filters_and_drops_sensitive_data(sandbox):
    sandbox.write_config(sandbox.mock_server_yaml())
    with AuditSink(sandbox.audit_path) as sink:
        sink.record("EXECUTION_UNKNOWN_BLOCKED", server="mock", tool="write", outcome="DENIED")
        sink.record(
            "EXECUTION_UNKNOWN_BLOCKED", server="mock", tool="write", outcome="DENIED",
            token="fixture-private-token", reason="/home/operator/.ssh/private",
        )
        sink.record("EXECUTION_UNKNOWN_BLOCKED", server="other", tool="write")
    with sandbox.audit_path.open("ab") as handle:
        handle.write(b"\xff{\n")
    result = sandbox.run(
        "audit", "tail", "--server", "mock", "--tool", "write", "--decision", "UNKNOWN",
        "--code", "-32010", "--n", "1", "--json",
    )
    assert result.code == 0
    records = json.loads(result.out)["records"]
    assert len(records) == 1
    assert records[0]["code"] == -32010
    assert "fixture-private-token" not in result.out + result.err
    assert "/home/operator" not in result.out + result.err
    assert "skipped 1" in result.err


def test_gt102_stats_counts_calls_and_timings(sandbox):
    sandbox.write_config(sandbox.mock_server_yaml())
    with AuditSink(sandbox.audit_path) as sink:
        common = {"server": "mock", "tool": "write"}
        sink.record("APPROVAL_CREATED", approval_id="a", **common)
        sink.record("APPROVAL_WAIT", duration_ms=30, approval_status="APPROVED", **common)
        sink.record("TOOL_CALL_ALLOWED", outcome="ALLOWED", method="tools/call", approval_id="a", **common)
        sink.record("APPROVAL_CREATED", approval_id="b", **common)
        sink.record("APPROVAL_WAIT", duration_ms=50, approval_status="EXPIRED", code=-32006, **common)
        sink.record("POLICY_DENIED", outcome="DENIED", method="tools/call", **common)
        sink.record("EXECUTION_UNKNOWN_BLOCKED", outcome="DENIED", **common)
        sink.record("SANDBOX_STARTED", server="mock", duration_ms=12)
    with sandbox.audit_path.open("a") as handle:
        handle.write("{\n")
    result = sandbox.run("audit", "stats", "--by", "server", "--window", "1h", "--json")
    assert result.code == 0
    stats = json.loads(result.out)
    assert stats["unknown_unresolved"] == 0
    group = stats["groups"]["mock"]
    assert group["requests"] == 4
    assert group["require_approval"] == 2
    assert group["blocked_rate"] == 0.5
    assert group["unknown_blocked"] == group["approval_timeouts"] == 1
    assert group["approval"] == {"count": 2, "mean_ms": 40, "p95_ms": 50}
    assert group["sandbox"] == {"count": 1, "mean_ms": 12, "p95_ms": 12}
    assert "skipped 1" in result.err
