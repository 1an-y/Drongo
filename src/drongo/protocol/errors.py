"""Standardized MCP / JSON-RPC 2.0 error codes, exceptions, and response builders."""

from __future__ import annotations

from enum import IntEnum
from typing import Any

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603


class DrongoErrorCode(IntEnum):
    """Frozen Drongo interception error codes (SPEC-v0.1.1 §5.5, SPEC-v0.2 §8)."""

    LOCK_MISSING = -32001
    LOCK_DRIFT = -32002
    POLICY_DENIED = -32003
    UNKNOWN_TOOL = -32004
    UPSTREAM_TIMEOUT = -32005
    # One wire code for both approval refusals; `data.reason` tells them apart.
    APPROVAL_DENIED = -32006
    APPROVAL_TIMEOUT = -32006
    SERVER_NOT_READY = -32007
    METHOD_NOT_ALLOWED = -32008
    UNSUPPORTED_PROTOCOL_VERSION = -32009
    EXECUTION_STATE_UNKNOWN = -32010


class ProtocolError(Exception):
    """Base exception for protocol validation and framing failures."""


class NetworkPolicyDenied(ProtocolError):
    """A destination was refused before opening a connection."""

    def __init__(self, *, dispatch_unknown: bool = False) -> None:
        super().__init__("Outbound network policy denied the connection.")
        self.dispatch_unknown = dispatch_unknown


class InvalidJsonRpcError(ProtocolError):
    """Raised when an incoming frame is not valid JSON-RPC 2.0."""

    def __init__(self, message: str, *, code: int = JSONRPC_INVALID_REQUEST) -> None:
        super().__init__(message)
        self.code = code


class FrameTooLargeError(ProtocolError):
    """Raised when an incoming or outgoing frame exceeds its configured byte cap."""

    def __init__(
        self,
        message: str,
        *,
        limit_bytes: int,
        actual_bytes: int,
        is_notification: bool = False,
        method: str | None = None,
    ) -> None:
        super().__init__(message)
        self.limit_bytes = limit_bytes
        self.actual_bytes = actual_bytes
        self.is_notification = is_notification
        self.method = method


class UnsupportedProtocolVersionError(ProtocolError):
    """Raised when the negotiated MCP protocolVersion is outside the v0.1 whitelist."""

    def __init__(self, version: Any) -> None:
        super().__init__(f"Unsupported MCP protocol version: {version!r}")
        self.version = version


def make_error_response(
    request_id: int | str | None,
    code: int | DrongoErrorCode,
    message: str,
    *,
    data: Any = None,
) -> dict[str, Any]:
    """Construct a JSON-RPC 2.0 error response preserving exact request_id type."""
    if isinstance(request_id, bool):
        raise ValueError("JSON-RPC request_id must not be a boolean.")
    error_obj: dict[str, Any] = {
        "code": int(code),
        "message": message,
    }
    if data is not None:
        error_obj["data"] = data
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": error_obj,
    }


def lock_missing_error(
    request_id: int | str | None,
    message: str = "Missing drongo.lock entry for target server",
    *,
    data: Any = None,
) -> dict[str, Any]:
    return make_error_response(request_id, DrongoErrorCode.LOCK_MISSING, message, data=data)


def lock_drift_error(
    request_id: int | str | None,
    message: str = "Integrity lock drift detected",
    *,
    data: Any = None,
) -> dict[str, Any]:
    return make_error_response(request_id, DrongoErrorCode.LOCK_DRIFT, message, data=data)


def policy_denied_error(
    request_id: int | str | None,
    message: str = "Tool invocation denied by effective policy",
    *,
    data: Any = None,
) -> dict[str, Any]:
    return make_error_response(request_id, DrongoErrorCode.POLICY_DENIED, message, data=data)


def unknown_tool_error(
    request_id: int | str | None,
    message: str = "Tool not found in locked manifest",
    *,
    data: Any = None,
) -> dict[str, Any]:
    return make_error_response(request_id, DrongoErrorCode.UNKNOWN_TOOL, message, data=data)


def upstream_timeout_error(
    request_id: int | str | None,
    message: str = "Upstream request or verification timed out",
    *,
    data: Any = None,
) -> dict[str, Any]:
    return make_error_response(request_id, DrongoErrorCode.UPSTREAM_TIMEOUT, message, data=data)


def server_not_ready_error(
    request_id: int | str | None,
    message: str = "Server runtime is not ready",
    *,
    data: Any = None,
) -> dict[str, Any]:
    return make_error_response(request_id, DrongoErrorCode.SERVER_NOT_READY, message, data=data)


def approval_error(
    request_id: int | str | None,
    *,
    reason: str,
    approval_id: str,
) -> dict[str, Any]:
    """A -32006 refusal (human denial or watchdog timeout); `data.reason` tells which."""
    return make_error_response(
        request_id,
        DrongoErrorCode.APPROVAL_DENIED,
        "Tool invocation was not approved",
        data={"reason": reason, "approval_id": approval_id},
    )


def execution_unknown_error(
    request_id: int | str | None,
    *,
    exec_id: str,
) -> dict[str, Any]:
    """A -32010 block: an identical earlier call has an unresolved outcome; `data`
    carries the ledger record to review and how to unblock (SPEC-v0.2 §6.4)."""
    return make_error_response(
        request_id,
        DrongoErrorCode.EXECUTION_STATE_UNKNOWN,
        "An identical earlier call has an unresolved outcome",
        data={
            "reason": "EXECUTION_STATE_UNKNOWN",
            "exec_id": exec_id,
            "hint": "review the external system, then run: "
            'drongo state resolve <exec_id> --note "<what actually happened>"',
        },
    )


def method_not_allowed_error(
    request_id: int | str | None,
    method: str | None = None,
    *,
    data: Any = None,
) -> dict[str, Any]:
    detail = f"Method not allowed by v0.1 policy matrix: {method}" if method else "Method not allowed by v0.1 policy matrix"
    return make_error_response(
        request_id,
        DrongoErrorCode.METHOD_NOT_ALLOWED,
        detail,
        data=data,
    )


def unsupported_protocol_version_error(
    request_id: int | str | None,
    version: Any = None,
    *,
    data: Any = None,
) -> dict[str, Any]:
    detail = (
        f"Unsupported MCP protocol version: {version!r}"
        if version is not None
        else "Unsupported MCP protocol version"
    )
    return make_error_response(
        request_id,
        DrongoErrorCode.UNSUPPORTED_PROTOCOL_VERSION,
        detail,
        data=data,
    )
