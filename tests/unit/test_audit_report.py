from drongo.cli.audit import _project, _stats


def test_projection_omits_payload_and_invalid_fields():
    assert _project({
        "event": "POLICY_DENIED",
        "tool": "/private/file",
        "code": True,
        "ts": "private text",
        "details": {"refresh_token": "private"},
        "duration_ms": float("inf"),
        "outcome": "DENIED",
    }) == {
        "event": "POLICY_DENIED", "tool": "[REDACTED]", "outcome": "DENIED",
        "decision": "DENY",
    }


def test_stats_does_not_count_approval_dispatch_twice():
    result = _stats([
        {"event": "APPROVAL_CREATED", "tool": "write", "approval_id": "123"},
        {"event": "TOOL_CALL_ALLOWED", "outcome": "ALLOWED", "tool": "write",
         "method": "tools/call", "approval_id": "123"},
    ], window="all", by="tool")
    assert result["groups"]["write"]["requests"] == 1
