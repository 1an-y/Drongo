"""Bidirectional MCP Method Policy Matrix and message frame size limits."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from drongo.protocol.errors import DrongoErrorCode, FrameTooLargeError
from drongo.protocol.jsonrpc import JsonRpcMessage, MessageKind

MAX_FRAME_BYTES = 16 * 1024 * 1024
MAX_NOTIFICATION_FRAME_BYTES = 1 * 1024 * 1024

LIMITED_NOTIFICATION_METHODS: frozenset[str] = frozenset(
    {"notifications/progress", "notifications/message"}
)


TARGET_METHODS = {"resources/read": "resource", "prompts/get": "prompt"}
GOVERNED_METHODS = frozenset({"tools/call", *TARGET_METHODS})
TARGET_CHANGED = {
    "notifications/resources/list_changed": "resource",
    "notifications/prompts/list_changed": "prompt",
}


class Direction(str, Enum):
    CLIENT_TO_SERVER = "client_to_server"
    SERVER_TO_CLIENT = "server_to_client"


class MethodAction(str, Enum):
    ALLOW = "allow"
    INTERCEPT_INITIALIZE = "intercept_initialize"
    INTERCEPT_TOOLS_LIST = "intercept_tools_list"
    INTERCEPT_TOOLS_CALL = "intercept_tools_call"
    TRANSLATE_CANCELLED = "translate_cancelled"
    TRIGGER_REVERIFY = "trigger_reverify"
    ALLOW_NOTIFICATION_SANITIZED = "allow_notification_sanitized"
    DROP_AND_AUDIT = "drop_and_audit"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class MethodPolicyDecision:
    direction: Direction
    method: str | None
    message_kind: MessageKind
    action: MethodAction
    error_code: int | None = None
    reason: str = ""


def evaluate_method_policy(
    direction: Direction,
    message: JsonRpcMessage,
) -> MethodPolicyDecision:
    """Evaluate a bidirectional JSON-RPC message against the frozen v0.1 Method Policy Matrix."""
    if message.kind is MessageKind.RESPONSE:
        return MethodPolicyDecision(
            direction=direction,
            method=None,
            message_kind=message.kind,
            action=MethodAction.ALLOW,
            reason="response",
        )

    method = message.method or ""

    if direction is Direction.CLIENT_TO_SERVER:
        if message.kind is MessageKind.REQUEST:
            if method == "initialize":
                return MethodPolicyDecision(
                    direction=direction,
                    method=method,
                    message_kind=message.kind,
                    action=MethodAction.INTERCEPT_INITIALIZE,
                    reason="initialize_intercept",
                )
            if method == "ping":
                return MethodPolicyDecision(
                    direction=direction,
                    method=method,
                    message_kind=message.kind,
                    action=MethodAction.ALLOW,
                    reason="ping_allow",
                )
            if method == "tools/list":
                return MethodPolicyDecision(
                    direction=direction,
                    method=method,
                    message_kind=message.kind,
                    action=MethodAction.INTERCEPT_TOOLS_LIST,
                    reason="tools_list_intercept",
                )
            if method in GOVERNED_METHODS:
                return MethodPolicyDecision(
                    direction=direction,
                    method=method,
                    message_kind=message.kind,
                    action=MethodAction.INTERCEPT_TOOLS_CALL,
                    reason="tools_call_intercept",
                )
            return MethodPolicyDecision(
                direction=direction,
                method=method,
                message_kind=message.kind,
                action=MethodAction.DENY,
                error_code=int(DrongoErrorCode.METHOD_NOT_ALLOWED),
                reason="client_method_default_deny",
            )

        # Client -> Server NOTIFICATION
        if method == "notifications/initialized":
            return MethodPolicyDecision(
                direction=direction,
                method=method,
                message_kind=message.kind,
                action=MethodAction.ALLOW,
                reason="initialized_allow",
            )
        if method == "notifications/cancelled":
            return MethodPolicyDecision(
                direction=direction,
                method=method,
                message_kind=message.kind,
                action=MethodAction.TRANSLATE_CANCELLED,
                reason="cancelled_translate",
            )
        return MethodPolicyDecision(
            direction=direction,
            method=method,
            message_kind=message.kind,
            action=MethodAction.DROP_AND_AUDIT,
            reason="unrecognized_client_notification_drop",
        )

    # Direction.SERVER_TO_CLIENT
    if message.kind is MessageKind.REQUEST:
        return MethodPolicyDecision(
            direction=direction,
            method=method,
            message_kind=message.kind,
            action=MethodAction.DENY,
            error_code=int(DrongoErrorCode.METHOD_NOT_ALLOWED),
            reason="server_reverse_request_default_deny",
        )

    # Server -> Client NOTIFICATION
    if method == "notifications/tools/list_changed":
        return MethodPolicyDecision(
            direction=direction,
            method=method,
            message_kind=message.kind,
            action=MethodAction.TRIGGER_REVERIFY,
            reason="tools_list_changed_reverify",
        )
    if method in TARGET_CHANGED:
        return MethodPolicyDecision(
            direction=direction, method=method, message_kind=message.kind,
            action=MethodAction.TRIGGER_REVERIFY, reason="target_list_changed",
        )
    if method in LIMITED_NOTIFICATION_METHODS:
        return MethodPolicyDecision(
            direction=direction,
            method=method,
            message_kind=message.kind,
            action=MethodAction.ALLOW_NOTIFICATION_SANITIZED,
            reason="status_notification_allow",
        )
    return MethodPolicyDecision(
        direction=direction,
        method=method,
        message_kind=message.kind,
        action=MethodAction.DROP_AND_AUDIT,
        reason="server_notification_drop",
    )


def check_message_frame_size(raw_size: int, message: JsonRpcMessage) -> None:
    """Enforce 16 MB general cap and 1 MB cap for progress/message notifications."""
    if raw_size > MAX_FRAME_BYTES:
        raise FrameTooLargeError(
            f"Frame size {raw_size} exceeds 16 MB limit ({MAX_FRAME_BYTES} bytes).",
            limit_bytes=MAX_FRAME_BYTES,
            actual_bytes=raw_size,
            is_notification=(message.kind is MessageKind.NOTIFICATION),
            method=message.method,
        )
    if (
        message.kind is MessageKind.NOTIFICATION
        and message.method in LIMITED_NOTIFICATION_METHODS
        and raw_size > MAX_NOTIFICATION_FRAME_BYTES
    ):
        raise FrameTooLargeError(
            f"Notification '{message.method}' size {raw_size} exceeds 1 MB limit "
            f"({MAX_NOTIFICATION_FRAME_BYTES} bytes).",
            limit_bytes=MAX_NOTIFICATION_FRAME_BYTES,
            actual_bytes=raw_size,
            is_notification=True,
            method=message.method,
        )
