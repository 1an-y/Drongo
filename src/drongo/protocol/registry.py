"""Full bidirectional JSON-RPC Request ID translation registry."""

from __future__ import annotations

import asyncio
import copy
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from drongo.protocol.errors import InvalidJsonRpcError
from drongo.protocol.jsonrpc import (
    JsonRpcId,
    JsonRpcMessage,
    MessageKind,
    is_valid_jsonrpc_id,
)


@dataclass(frozen=True, slots=True)
class ClientRequestEntry:
    upstream_id: int
    client_id: JsonRpcId
    method: str
    started_at: float


@dataclass(frozen=True, slots=True)
class InternalRequestEntry:
    upstream_id: int
    future: asyncio.Future[JsonRpcMessage]
    purpose: str
    started_at: float


class RequestRegistry:
    """Monotonically translates all upstream IDs with physical client/internal separation."""

    def __init__(self, *, allocate_upstream_id: Callable[[], int] | None = None) -> None:
        self._next_upstream_id: int = 1
        self._shared_allocator = allocate_upstream_id
        self._client_by_upstream: dict[int, ClientRequestEntry] = {}
        self._upstream_by_client_key: dict[tuple[type, JsonRpcId], int] = {}
        self._internal_by_upstream: dict[int, InternalRequestEntry] = {}

    @property
    def in_flight_client_count(self) -> int:
        return len(self._client_by_upstream)

    @property
    def in_flight_internal_count(self) -> int:
        return len(self._internal_by_upstream)

    def _allocate_upstream_id(self) -> int:
        if self._shared_allocator is not None:
            return self._shared_allocator()
        uid = self._next_upstream_id
        self._next_upstream_id += 1
        return uid

    def register_client_request(
        self,
        client_id: JsonRpcId,
        method: str,
    ) -> tuple[int, ClientRequestEntry]:
        """Assign a fresh upstream ID for a client request, preserving (type, value)."""
        if not is_valid_jsonrpc_id(client_id):
            raise InvalidJsonRpcError("Invalid client JSON-RPC ID.")
        client_key = (type(client_id), client_id)
        if client_key in self._upstream_by_client_key:
            raise InvalidJsonRpcError(
                f"Duplicate in-flight client JSON-RPC ID: {client_id!r}"
            )
        upstream_id = self._allocate_upstream_id()
        entry = ClientRequestEntry(
            upstream_id=upstream_id,
            client_id=client_id,
            method=method,
            started_at=time.monotonic(),
        )
        self._client_by_upstream[upstream_id] = entry
        self._upstream_by_client_key[client_key] = upstream_id
        return upstream_id, entry

    def register_internal_request(
        self,
        purpose: str,
        *,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> tuple[int, asyncio.Future[JsonRpcMessage]]:
        """Assign a fresh upstream ID and Future in a separate table from client requests."""
        target_loop = asyncio.get_running_loop() if loop is None else loop
        future: asyncio.Future[JsonRpcMessage] = target_loop.create_future()
        upstream_id = self._allocate_upstream_id()
        entry = InternalRequestEntry(
            upstream_id=upstream_id,
            future=future,
            purpose=purpose,
            started_at=time.monotonic(),
        )
        self._internal_by_upstream[upstream_id] = entry
        return upstream_id, future

    def translate_client_request(
        self,
        message: JsonRpcMessage,
    ) -> tuple[dict[str, Any], ClientRequestEntry]:
        """Register client request and return a shallow-copied payload with new upstream ID."""
        if message.kind is not MessageKind.REQUEST or message.id is None or message.method is None:
            raise InvalidJsonRpcError("Only JSON-RPC requests can be registered.")
        upstream_id, entry = self.register_client_request(message.id, message.method)
        outbound = copy.deepcopy(message.raw)
        outbound["id"] = upstream_id
        return outbound, entry

    def restore_client_response(
        self,
        response: JsonRpcMessage,
        entry: ClientRequestEntry,
        *,
        override_result: Any | None = None,
    ) -> dict[str, Any]:
        """Build response payload restoring exact original client_id type."""
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": entry.client_id,
        }
        if override_result is not None:
            payload["result"] = copy.deepcopy(override_result)
        elif "result" in response.raw:
            payload["result"] = copy.deepcopy(response.result)
        else:
            payload["error"] = copy.deepcopy(response.error)
        return payload

    def resolve_upstream_response(
        self,
        response: JsonRpcMessage,
    ) -> tuple[str, ClientRequestEntry | InternalRequestEntry | None]:
        """Match and remove an upstream response by upstream_id across separate tables."""
        if response.kind is not MessageKind.RESPONSE:
            return "unknown", None
        uid = response.id
        if type(uid) is not int:
            return "unknown", None

        internal_entry = self._internal_by_upstream.pop(uid, None)
        if internal_entry is not None:
            if not internal_entry.future.done():
                internal_entry.future.set_result(response)
            return "internal", internal_entry

        client_entry = self._client_by_upstream.pop(uid, None)
        if client_entry is not None:
            self._upstream_by_client_key.pop((type(client_entry.client_id), client_entry.client_id), None)
            return "client", client_entry

        return "unknown", None

    def translate_cancelled_notification(
        self,
        message: JsonRpcMessage,
    ) -> dict[str, Any] | None:
        """Translate notifications/cancelled requestId ONLY for registered in-flight client IDs."""
        if message.kind is not MessageKind.NOTIFICATION or message.method != "notifications/cancelled":
            return None
        if not isinstance(message.params, dict) or "requestId" not in message.params:
            return None
        raw_req_id = message.params["requestId"]
        if not is_valid_jsonrpc_id(raw_req_id):
            return None
        upstream_id = self._upstream_by_client_key.get((type(raw_req_id), raw_req_id))
        if upstream_id is None:
            return None
        outbound = copy.deepcopy(message.raw)
        outbound["params"]["requestId"] = upstream_id
        return outbound

    def drop_client_request(self, upstream_id: int) -> ClientRequestEntry | None:
        entry = self._client_by_upstream.pop(upstream_id, None)
        if entry is not None:
            self._upstream_by_client_key.pop((type(entry.client_id), entry.client_id), None)
        return entry

    def drain_client_requests(self) -> tuple[ClientRequestEntry, ...]:
        entries = tuple(self._client_by_upstream.values())
        self._client_by_upstream.clear()
        self._upstream_by_client_key.clear()
        return entries

    def drop_internal_request(self, upstream_id: int) -> InternalRequestEntry | None:
        return self._internal_by_upstream.pop(upstream_id, None)

    def cancel_all_internal(self, exc: BaseException) -> None:
        for uid in list(self._internal_by_upstream):
            entry = self._internal_by_upstream.pop(uid)
            if not entry.future.done():
                entry.future.set_exception(exc)
