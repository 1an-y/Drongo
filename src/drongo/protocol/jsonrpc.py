"""Strict JSON-RPC 2.0 parsing and serialization preserving exact ID types."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

from drongo.protocol.errors import (
    JSONRPC_INVALID_REQUEST,
    JSONRPC_PARSE_ERROR,
    InvalidJsonRpcError,
)

JsonRpcId = int | str


class MessageKind(str, Enum):
    REQUEST = "request"
    NOTIFICATION = "notification"
    RESPONSE = "response"


@dataclass(frozen=True, slots=True)
class JsonRpcMessage:
    """Parsed JSON-RPC 2.0 message keeping exact raw dict and ID type."""

    kind: MessageKind
    raw: dict[str, Any]
    id: JsonRpcId | None = None
    method: str | None = None
    params: Any = None
    result: Any = None
    error: dict[str, Any] | None = None


def is_valid_jsonrpc_id(value: Any) -> bool:
    """Return True iff value is an int (excluding bool) or str."""
    if isinstance(value, bool):
        return False
    return isinstance(value, (int, str))


def _reject_nonfinite_json(constant: str) -> Any:
    raise InvalidJsonRpcError(
        f"Invalid JSON numeric constant: {constant}",
        code=JSONRPC_PARSE_ERROR,
    )


def parse_jsonrpc_dict(obj: Any) -> JsonRpcMessage:
    """Validate and wrap a decoded JSON value as a single JSON-RPC 2.0 message."""
    if not isinstance(obj, dict):
        raise InvalidJsonRpcError(
            "JSON-RPC 2.0 message must be a JSON object (batch arrays are unsupported).",
            code=JSONRPC_INVALID_REQUEST,
        )
    if obj.get("jsonrpc") != "2.0":
        raise InvalidJsonRpcError(
            "Field 'jsonrpc' must equal '2.0'.",
            code=JSONRPC_INVALID_REQUEST,
        )

    if "method" in obj:
        method = obj["method"]
        if not isinstance(method, str) or not method:
            raise InvalidJsonRpcError(
                "Field 'method' must be a non-empty string.",
                code=JSONRPC_INVALID_REQUEST,
            )
        if "params" in obj:
            params = obj["params"]
            if params is not None and not isinstance(params, (dict, list)):
                raise InvalidJsonRpcError(
                    "Field 'params' must be an object or array.",
                    code=JSONRPC_INVALID_REQUEST,
                )
        else:
            params = None

        if "id" in obj:
            req_id = obj["id"]
            if not is_valid_jsonrpc_id(req_id):
                raise InvalidJsonRpcError(
                    "JSON-RPC request 'id' must be an integer (not bool) or string.",
                    code=JSONRPC_INVALID_REQUEST,
                )
            return JsonRpcMessage(
                kind=MessageKind.REQUEST,
                raw=obj,
                id=req_id,
                method=method,
                params=params,
            )

        return JsonRpcMessage(
            kind=MessageKind.NOTIFICATION,
            raw=obj,
            method=method,
            params=params,
        )

    # Response branch
    if "id" not in obj:
        raise InvalidJsonRpcError(
            "JSON-RPC response must contain 'id'.",
            code=JSONRPC_INVALID_REQUEST,
        )
    resp_id = obj["id"]
    has_result = "result" in obj
    has_error = "error" in obj
    if has_result == has_error:
        raise InvalidJsonRpcError(
            "JSON-RPC response must contain exactly one of 'result' or 'error'.",
            code=JSONRPC_INVALID_REQUEST,
        )
    if resp_id is None:
        if not has_error:
            raise InvalidJsonRpcError(
                "JSON-RPC response with 'id: null' is only valid for error payloads.",
                code=JSONRPC_INVALID_REQUEST,
            )
    elif not is_valid_jsonrpc_id(resp_id):
        raise InvalidJsonRpcError(
            "JSON-RPC response 'id' must be an integer (not bool), string, or null on error.",
            code=JSONRPC_INVALID_REQUEST,
        )

    if has_error:
        err = obj["error"]
        if not isinstance(err, dict):
            raise InvalidJsonRpcError(
                "JSON-RPC 'error' field must be an object.",
                code=JSONRPC_INVALID_REQUEST,
            )
        err_code = err.get("code")
        err_msg = err.get("message")
        if isinstance(err_code, bool) or not isinstance(err_code, int) or not isinstance(err_msg, str):
            raise InvalidJsonRpcError(
                "JSON-RPC 'error' object must contain integer 'code' and string 'message'.",
                code=JSONRPC_INVALID_REQUEST,
            )
        return JsonRpcMessage(
            kind=MessageKind.RESPONSE,
            raw=obj,
            id=resp_id,
            error=err,
        )

    return JsonRpcMessage(
        kind=MessageKind.RESPONSE,
        raw=obj,
        id=resp_id,
        result=obj["result"],
    )


def parse_jsonrpc_bytes(raw_line: bytes) -> JsonRpcMessage:
    """Decode UTF-8 newline-delimited JSON bytes into a validated JsonRpcMessage."""
    try:
        text = raw_line.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidJsonRpcError(
            f"Invalid UTF-8 in JSON-RPC frame: {exc}",
            code=JSONRPC_PARSE_ERROR,
        ) from exc

    try:
        decoded = json.loads(text, parse_constant=_reject_nonfinite_json)
    except json.JSONDecodeError as exc:
        raise InvalidJsonRpcError(
            f"Malformed JSON in frame: {exc}",
            code=JSONRPC_PARSE_ERROR,
        ) from exc

    return parse_jsonrpc_dict(decoded)


def serialize_jsonrpc(payload: Mapping[str, Any]) -> bytes:
    """Serialize a JSON-RPC 2.0 object to compact single-line UTF-8 bytes with trailing LF."""
    return (
        json.dumps(
            payload,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        + b"\n"
    )
