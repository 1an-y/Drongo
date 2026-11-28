"""drongod link (client side) and the UDS control-protocol rules shared with the daemon
(SPEC-v0.3 §3.1).

Frames are the same newline-delimited JSON-RPC the stdio bridge speaks; control
messages travel as `{"drongo_control": {...}}` envelopes — a top-level key no valid
JSON-RPC 2.0 message can carry, so the relay strips them and they can never be
confused with protocol traffic. `httpx` is not used here: the daemon side is pure
stdlib asyncio (INV-24 / ADR-008), and this module adds no third-party import.

Peer identity: every accepted connection is checked BEFORE its first byte is read
via SO_PEERCRED (Linux) / getpeereid-equivalent (macOS); a different UID is closed
on sight.
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import platform
import socket
import struct
from collections.abc import Callable
from contextlib import suppress
from typing import Any

from drongo.protocol import (
    MAX_FRAME_BYTES,
    JsonRpcMessage,
    parse_jsonrpc_bytes,
    serialize_jsonrpc,
)

CONTROL_KEY = "drongo_control"
SOCKET_FILENAME = "drongod.sock"
TOKEN_FILENAME = "drongod.token"
PID_FILENAME = "drongod.pid"

UDS_STREAM_LIMIT = MAX_FRAME_BYTES + 2
_PLATFORM = platform.system()


def encode_control(payload: dict[str, Any]) -> bytes:
    """One newline-delimited control envelope."""
    return (
        json.dumps({CONTROL_KEY: payload}, separators=(",", ":")).encode("utf-8")
        + b"\n"
    )


def split_frame(raw: bytes) -> tuple[dict[str, Any] | None, bytes]:
    """Classify one newline-terminated JSON blob: (control_payload, jsonrpc_raw)."""
    parsed = json.loads(raw)
    if isinstance(parsed, dict) and parsed.keys() == {CONTROL_KEY}:
        control = parsed[CONTROL_KEY]
        return (control if isinstance(control, dict) else {}), b""
    return None, raw


def peer_uid(sock: socket.socket) -> int | None:
    """The connected peer's effective UID, or None when it cannot be determined
    (a None never authenticates: callers must refuse)."""
    try:
        if _PLATFORM == "Linux":
            data = sock.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3I")
            )
            _, uid, _ = struct.unpack("3I", data)
            return uid
        if _PLATFORM == "Darwin":
            getpeereid = ctypes.CDLL(None).getpeereid
            uid, gid = ctypes.c_uint(), ctypes.c_uint()
            if getpeereid(sock.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0:
                return uid.value
        return None
    except OSError:
        return None


def verify_peer_uid(sock: socket.socket, expected_uid: int) -> bool:
    return peer_uid(sock) == expected_uid


class DaemonFrameWriter:
    """Newline-JSON writer over an asyncio UDS stream (same framing contract as
    StdioFrameWriter; the 16 MB cap applies to protocol frames, control envelopes
    are tiny)."""

    def __init__(
        self, stream: asyncio.StreamWriter, *, max_frame_bytes: int = MAX_FRAME_BYTES
    ) -> None:
        self._stream = stream
        self._max = max_frame_bytes
        self._lock = asyncio.Lock()

    async def write_message(self, payload: Any) -> None:
        data = serialize_jsonrpc(payload)
        if len(data) - 1 > self._max:
            from drongo.protocol import FrameTooLargeError

            raise FrameTooLargeError(
                f"Outgoing frame size {len(data) - 1} exceeds the hard cap.",
                limit_bytes=self._max,
                actual_bytes=len(data) - 1,
            )
        async with self._lock:
            self._stream.write(data)
            await self._stream.drain()

    async def write_control(self, payload: dict[str, Any]) -> None:
        data = encode_control(payload)
        async with self._lock:
            self._stream.write(data)
            await self._stream.drain()

    async def close(self) -> None:
        async with self._lock:
            if not self._stream.is_closing():
                self._stream.close()
            with suppress(ConnectionError):
                await self._stream.wait_closed()


class DaemonFrameReader:
    """Reader that classifies incoming blobs: JSON-RPC messages pass through, control
    envelopes go to `on_control`. `read_message()` mirrors StdioFrameReader's surface
    (None on EOF)."""

    def __init__(
        self,
        stream: asyncio.StreamReader,
        *,
        on_control: Callable[[dict[str, Any]], Any] | None = None,
        max_frame_bytes: int = MAX_FRAME_BYTES,
    ) -> None:
        self._stream = stream
        self._on_control = on_control
        self._max = max_frame_bytes

    async def read_message(self) -> JsonRpcMessage | None:
        while True:
            try:
                line = await self._stream.readline()
            except ValueError as exc:
                from drongo.protocol import FrameTooLargeError

                raise FrameTooLargeError(
                    "Daemon frame exceeds the hard cap.",
                    limit_bytes=self._max,
                    actual_bytes=self._max + 1,
                ) from exc
            if not line:
                return None
            if len(line) - 1 > self._max:
                from drongo.protocol import FrameTooLargeError

                raise FrameTooLargeError(
                    f"Frame size {len(line) - 1} exceeds the hard cap.",
                    limit_bytes=self._max,
                    actual_bytes=len(line) - 1,
                )
            stripped = line.rstrip(b"\r\n")
            if not stripped:
                continue
            try:
                control, raw = split_frame(stripped)
            except ValueError:
                # Not JSON at all: a protocol-level frame; parse_jsonrpc will reject.
                raw = stripped
                control = None
            if control is not None:
                if self._on_control is not None:
                    outcome = self._on_control(control)
                    if asyncio.iscoroutine(outcome):
                        await outcome
                continue
            message = parse_jsonrpc_bytes(raw)
            from drongo.protocol import check_message_frame_size

            check_message_frame_size(len(raw), message)
            return message


async def open_daemon_connection(socket_path):
    reader, writer = await asyncio.open_unix_connection(
        str(socket_path), limit=UDS_STREAM_LIMIT
    )
    if peer_uid(writer.get_extra_info("socket")) != os.getuid():
        writer.close()
        raise PermissionError("drongod peer UID does not match")
    return reader, writer
