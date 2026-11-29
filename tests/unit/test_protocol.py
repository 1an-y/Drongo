"""Unit tests for drongo.protocol (JSON-RPC 2.0, versions, policy matrix, errors, RequestRegistry)."""

from __future__ import annotations

import asyncio

import pytest

from drongo.protocol import (
    approval_error,
    MAX_FRAME_BYTES,
    MAX_NOTIFICATION_FRAME_BYTES,
    SUPPORTED_PROTOCOL_VERSIONS,
    Direction,
    DrongoErrorCode,
    FrameTooLargeError,
    InvalidJsonRpcError,
    MessageKind,
    MethodAction,
    RequestRegistry,
    UnsupportedProtocolVersionError,
    check_message_frame_size,
    evaluate_method_policy,
    is_supported_protocol_version,
    lock_drift_error,
    lock_missing_error,
    make_error_response,
    method_not_allowed_error,
    parse_jsonrpc_bytes,
    parse_jsonrpc_dict,
    policy_denied_error,
    prune_initialize_result,
    serialize_jsonrpc,
    server_not_ready_error,
    unknown_tool_error,
    unsupported_protocol_version_error,
    upstream_timeout_error,
)


def test_jsonrpc_id_type_preservation_and_validation() -> None:
    int_msg = parse_jsonrpc_bytes(b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
    str_msg = parse_jsonrpc_bytes(b'{"jsonrpc":"2.0","id":"1","method":"ping"}')
    assert int_msg.kind is MessageKind.REQUEST
    assert type(int_msg.id) is int and int_msg.id == 1
    assert str_msg.kind is MessageKind.REQUEST
    assert type(str_msg.id) is str and str_msg.id == "1"

    notif = parse_jsonrpc_bytes(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
    assert notif.kind is MessageKind.NOTIFICATION
    assert notif.id is None

    resp = parse_jsonrpc_bytes(b'{"jsonrpc":"2.0","id":"abc","result":null}')
    assert resp.kind is MessageKind.RESPONSE
    assert resp.id == "abc"
    assert resp.result is None

    # Reject bool id, float id, null request id, batch array, NaN, bad jsonrpc version
    for bad in (
        b'{"jsonrpc":"2.0","id":true,"method":"ping"}',
        b'{"jsonrpc":"2.0","id":1.5,"method":"ping"}',
        b'{"jsonrpc":"2.0","id":null,"method":"ping"}',
        b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]',
        b'{"jsonrpc":"1.0","id":1,"method":"ping"}',
        b'{"jsonrpc":"2.0","id":1,"method":"ping","params":NaN}',
    ):
        with pytest.raises(InvalidJsonRpcError):
            parse_jsonrpc_bytes(bad)


def test_supported_protocol_versions_and_capabilities_pruning() -> None:
    assert SUPPORTED_PROTOCOL_VERSIONS == (
        "2024-11-05",
        "2025-03-26",
        "2025-06-18",
        "2025-11-25",
    )
    for ver in SUPPORTED_PROTOCOL_VERSIONS:
        assert is_supported_protocol_version(ver) is True
    assert is_supported_protocol_version("2026-07-28") is False
    assert is_supported_protocol_version(None) is False

    pruned = prune_initialize_result(
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {
                "tools": {"listChanged": True},
                "logging": {},
                "resources": {"subscribe": True},
                "prompts": {"listChanged": True},
                "completions": {},
                "experimental": {"unsafe": 1},
            },
            "serverInfo": {"name": "demo", "version": "1.0"},
        }
    )
    assert set(pruned["capabilities"]) == {"tools", "logging"}
    assert pruned["serverInfo"] == {"name": "demo", "version": "1.0"}

    with pytest.raises(UnsupportedProtocolVersionError):
        prune_initialize_result({"protocolVersion": "2026-07-28", "capabilities": {}})


def test_bidirectional_method_policy_matrix() -> None:
    c2s_cases = [
        ("initialize", 1, MethodAction.INTERCEPT_INITIALIZE),
        ("ping", 2, MethodAction.ALLOW),
        ("tools/list", 3, MethodAction.INTERCEPT_TOOLS_LIST),
        ("tools/call", 4, MethodAction.INTERCEPT_TOOLS_CALL),
        ("resources/list", 5, MethodAction.DENY),
        ("resources/read", 6, MethodAction.INTERCEPT_TOOLS_CALL),
        ("resources/templates/list", 7, MethodAction.DENY),
        ("resources/subscribe", 8, MethodAction.DENY),
        ("prompts/list", 9, MethodAction.DENY),
        ("prompts/get", 10, MethodAction.INTERCEPT_TOOLS_CALL),
        ("custom/unknown_method", 11, MethodAction.DENY),
    ]
    for method, req_id, expected_action in c2s_cases:
        msg = parse_jsonrpc_dict({"jsonrpc": "2.0", "id": req_id, "method": method})
        decision = evaluate_method_policy(Direction.CLIENT_TO_SERVER, msg)
        assert decision.action is expected_action
        if expected_action is MethodAction.DENY:
            assert decision.error_code == DrongoErrorCode.METHOD_NOT_ALLOWED

    for method, expected in [
        ("notifications/initialized", MethodAction.ALLOW),
        ("notifications/cancelled", MethodAction.TRANSLATE_CANCELLED),
        ("notifications/roots/list_changed", MethodAction.DROP_AND_AUDIT),
    ]:
        msg = parse_jsonrpc_dict({"jsonrpc": "2.0", "method": method})
        assert evaluate_method_policy(Direction.CLIENT_TO_SERVER, msg).action is expected

    for srv_req in ("sampling/createMessage", "elicitation/create", "roots/list", "unknown/reverse"):
        msg = parse_jsonrpc_dict({"jsonrpc": "2.0", "id": "srv-1", "method": srv_req})
        decision = evaluate_method_policy(Direction.SERVER_TO_CLIENT, msg)
        assert decision.action is MethodAction.DENY
        assert decision.error_code == DrongoErrorCode.METHOD_NOT_ALLOWED

    for srv_notif, expected in [
        ("notifications/tools/list_changed", MethodAction.TRIGGER_REVERIFY),
        ("notifications/progress", MethodAction.ALLOW_NOTIFICATION_SANITIZED),
        ("notifications/message", MethodAction.ALLOW_NOTIFICATION_SANITIZED),
        ("notifications/resources/updated", MethodAction.DROP_AND_AUDIT),
        ("notifications/prompts/list_changed", MethodAction.TRIGGER_REVERIFY),
    ]:
        msg = parse_jsonrpc_dict({"jsonrpc": "2.0", "method": srv_notif})
        assert evaluate_method_policy(Direction.SERVER_TO_CLIENT, msg).action is expected


def test_standardized_error_builders_and_frame_limits() -> None:
    assert lock_missing_error(1)["error"]["code"] == -32001
    assert lock_drift_error("a")["error"]["code"] == -32002
    assert policy_denied_error(2)["error"]["code"] == -32003
    assert unknown_tool_error(3)["error"]["code"] == -32004
    assert upstream_timeout_error(4)["error"]["code"] == -32005
    # One wire code for both approval refusals; data.reason distinguishes them.
    assert DrongoErrorCode.APPROVAL_DENIED == -32006
    assert DrongoErrorCode.APPROVAL_TIMEOUT == -32006
    assert DrongoErrorCode.EXECUTION_STATE_UNKNOWN == -32010
    refusal = approval_error(9, reason="APPROVAL_TIMEOUT", approval_id="a1")
    assert refusal["error"]["code"] == -32006
    assert refusal["error"]["data"] == {"reason": "APPROVAL_TIMEOUT", "approval_id": "a1"}
    assert server_not_ready_error(5)["error"]["code"] == -32007
    assert method_not_allowed_error("x", "resources/read")["error"]["code"] == -32008
    assert unsupported_protocol_version_error(6, "2026-07-28")["error"]["code"] == -32009
    assert make_error_response("raw-id", DrongoErrorCode.POLICY_DENIED, "denied")["id"] == "raw-id"

    prog = parse_jsonrpc_dict({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}})
    check_message_frame_size(MAX_NOTIFICATION_FRAME_BYTES, prog)
    with pytest.raises(FrameTooLargeError) as exc_info:
        check_message_frame_size(MAX_NOTIFICATION_FRAME_BYTES + 1, prog)
    assert exc_info.value.is_notification is True

    resp = parse_jsonrpc_dict({"jsonrpc": "2.0", "id": 1, "result": {}})
    check_message_frame_size(MAX_FRAME_BYTES, resp)
    with pytest.raises(FrameTooLargeError):
        check_message_frame_size(MAX_FRAME_BYTES + 1, resp)


async def test_request_registry_bidirectional_translation_and_cancellation() -> None:
    registry = RequestRegistry()

    int_msg = parse_jsonrpc_dict({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    str_msg = parse_jsonrpc_dict({"jsonrpc": "2.0", "id": "1", "method": "ping"})
    prefix_msg = parse_jsonrpc_dict({"jsonrpc": "2.0", "id": "__drongo_1", "method": "ping"})

    out_int, entry_int = registry.translate_client_request(int_msg)
    out_str, entry_str = registry.translate_client_request(str_msg)
    out_pfx, entry_pfx = registry.translate_client_request(prefix_msg)
    internal_uid, internal_fut = registry.register_internal_request("tools_list_probe")

    assert len({out_int["id"], out_str["id"], out_pfx["id"], internal_uid}) == 4
    assert registry.in_flight_client_count == 3
    assert registry.in_flight_internal_count == 1

    # Cancel notification translates client ID '1' (str) vs 1 (int) accurately
    cancel_str = parse_jsonrpc_dict(
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "1"}}
    )
    translated_cancel = registry.translate_cancelled_notification(cancel_str)
    assert translated_cancel is not None
    assert translated_cancel["params"]["requestId"] == out_str["id"]

    # Unknown or internal ID must not be translated
    cancel_unknown = parse_jsonrpc_dict(
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": internal_uid}}
    )
    assert registry.translate_cancelled_notification(cancel_unknown) is None

    # Resolve internal response cleanly without touching client tables
    internal_resp = parse_jsonrpc_dict(
        {"jsonrpc": "2.0", "id": internal_uid, "result": {"tools": []}}
    )
    origin, resolved_entry = registry.resolve_upstream_response(internal_resp)
    assert origin == "internal"
    assert resolved_entry is not None
    assert internal_fut.done() and internal_fut.result().result == {"tools": []}
    assert registry.in_flight_internal_count == 0

    # Resolve client responses and verify exact ID restoration
    for out_payload, expected_id in [
        (out_pfx, "__drongo_1"),
        (out_str, "1"),
        (out_int, 1),
    ]:
        up_resp = parse_jsonrpc_dict(
            {"jsonrpc": "2.0", "id": out_payload["id"], "result": {"echo": expected_id}}
        )
        orig, c_entry = registry.resolve_upstream_response(up_resp)
        assert orig == "client"
        assert c_entry is not None
        restored = registry.restore_client_response(up_resp, c_entry)
        assert type(restored["id"]) is type(expected_id)
        assert restored["id"] == expected_id
        assert serialize_jsonrpc(restored).endswith(b"\n")

    assert registry.in_flight_client_count == 0
