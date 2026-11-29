"""Asyncio stdio JSON-RPC 2.0 large-frame reader/writer and stderr isolation."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Mapping
from typing import Any, TextIO

from drongo.protocol import (
    MAX_FRAME_BYTES,
    FrameTooLargeError,
    JsonRpcMessage,
    check_message_frame_size,
    parse_jsonrpc_bytes,
    serialize_jsonrpc,
)


def write_diagnostic(message: str, *, stderr: TextIO | None = None) -> None:
    """Write a [drongo]-prefixed diagnostic line to stderr (never stdout)."""
    target = sys.stderr if stderr is None else stderr
    target.write(f"[drongo] {message}\n")
    target.flush()


class StdioFrameReader:
    """Chunk-buffered newline JSON-RPC reader immune to asyncio's 64 KB line limit."""

    def __init__(
        self,
        stream: asyncio.StreamReader,
        *,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        chunk_size: int = 65536,
    ) -> None:
        self._stream = stream
        self._max_frame_bytes = max_frame_bytes
        self._chunk_size = chunk_size
        self._buffer = bytearray()
        self._poisoned = False

    async def read_frame_bytes(self) -> bytes | None:
        """Read one newline-delimited frame up to max_frame_bytes, returning None on EOF."""
        if self._poisoned:
            raise FrameTooLargeError(
                "Reader stream poisoned after exceeding maximum frame size.",
                limit_bytes=self._max_frame_bytes,
                actual_bytes=self._max_frame_bytes + 1,
            )

        while True:
            nl_idx = self._buffer.find(b"\n")
            if nl_idx != -1:
                line = bytes(self._buffer[:nl_idx])
                del self._buffer[: nl_idx + 1]
                if line.endswith(b"\r"):
                    line = line[:-1]
                if len(line) > self._max_frame_bytes:
                    raise FrameTooLargeError(
                        f"Frame size {len(line)} exceeds hard cap of {self._max_frame_bytes} bytes.",
                        limit_bytes=self._max_frame_bytes,
                        actual_bytes=len(line),
                    )
                if not line.strip():
                    continue
                return line

            if len(self._buffer) > self._max_frame_bytes:
                actual = len(self._buffer)
                self._buffer.clear()
                self._poisoned = True
                raise FrameTooLargeError(
                    f"Unterminated frame exceeded hard cap of {self._max_frame_bytes} bytes.",
                    limit_bytes=self._max_frame_bytes,
                    actual_bytes=actual,
                )

            chunk = await self._stream.read(self._chunk_size)
            if chunk == b"":
                if not self._buffer:
                    return None
                line = bytes(self._buffer)
                self._buffer.clear()
                if line.endswith(b"\r"):
                    line = line[:-1]
                if len(line) > self._max_frame_bytes:
                    self._poisoned = True
                    raise FrameTooLargeError(
                        f"Final frame size {len(line)} exceeds hard cap of {self._max_frame_bytes} bytes.",
                        limit_bytes=self._max_frame_bytes,
                        actual_bytes=len(line),
                    )
                if not line.strip():
                    return None
                return line

            self._buffer.extend(chunk)

    async def read_message(self) -> JsonRpcMessage | None:
        """Read and validate the next JSON-RPC 2.0 frame, enforcing per-method limits."""
        raw = await self.read_frame_bytes()
        if raw is None:
            return None
        message = parse_jsonrpc_bytes(raw)
        check_message_frame_size(len(raw), message)
        return message


class StdioFrameWriter:
    """Thread/task-safe newline-delimited JSON-RPC 2.0 frame writer."""

    def __init__(
        self,
        stream: asyncio.StreamWriter,
        *,
        max_frame_bytes: int = MAX_FRAME_BYTES,
    ) -> None:
        self._stream = stream
        self._max_frame_bytes = max_frame_bytes
        self._lock = asyncio.Lock()

    async def write_message(self, payload: Mapping[str, Any]) -> None:
        data = serialize_jsonrpc(payload)
        frame_len = len(data) - 1  # excluding trailing LF
        if frame_len > self._max_frame_bytes:
            raise FrameTooLargeError(
                f"Outgoing frame size {frame_len} exceeds hard cap of {self._max_frame_bytes} bytes.",
                limit_bytes=self._max_frame_bytes,
                actual_bytes=frame_len,
            )
        async with self._lock:
            self._stream.write(data)
            await self._stream.drain()

    async def close(self) -> None:
        async with self._lock:
            if not self._stream.is_closing():
                self._stream.close()
                try:
                    await self._stream.wait_closed()
                except Exception:
                    pass


async def drain_stderr(
    stream: asyncio.StreamReader,
    *,
    stderr: TextIO | None = None,
    prefix: str = "[drongo][upstream] ",
    discard: bool = False,
) -> None:
    """Drain upstream stderr lines into proxy stderr (never stdout)."""
    if discard:
        while await stream.read(65536):
            pass
        return
    target = sys.stderr if stderr is None else stderr
    while True:
        chunk = await stream.readline()
        if not chunk:
            break
        text = chunk.decode("utf-8", errors="replace").rstrip("\r\n")
        target.write(f"{prefix}{text}\n")
        target.flush()


async def open_stdio_streams(
    *,
    limit: int = MAX_FRAME_BYTES + 1024,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Attach asyncio StreamReader/StreamWriter to process stdin/stdout pipes."""
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=limit)
    reader_protocol = asyncio.StreamReaderProtocol(reader)
    await loop.connect_read_pipe(lambda: reader_protocol, sys.stdin.buffer)

    writer_transport, writer_protocol = await loop.connect_write_pipe(
        asyncio.streams.FlowControlMixin,
        sys.stdout.buffer,
    )
    writer = asyncio.StreamWriter(writer_transport, writer_protocol, reader, loop)
    return reader, writer
