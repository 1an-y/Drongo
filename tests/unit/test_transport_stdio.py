"""Unit tests for drongo.transport.stdio (64 KB+ frames, 16 MB/1 MB hard caps, stdout purity)."""

from __future__ import annotations

import asyncio
import io
import socket

import pytest

from drongo.protocol import (
    MAX_FRAME_BYTES,
    MAX_NOTIFICATION_FRAME_BYTES,
    FrameTooLargeError,
    serialize_jsonrpc,
)
from drongo.transport import StdioFrameReader, StdioFrameWriter, write_diagnostic


async def test_stdio_reader_writer_handles_frames_above_64kb() -> None:
    sock_a, sock_b = socket.socketpair()
    sock_b.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    reader_stream, reader_side_writer = await asyncio.open_connection(sock=sock_a)
    _, writer_stream = await asyncio.open_connection(sock=sock_b)

    try:
        reader = StdioFrameReader(reader_stream)
        writer = StdioFrameWriter(writer_stream)

        big_blob = "X" * (256 * 1024)  # 256 KB (> 64 KB default asyncio limit)
        payload = {"jsonrpc": "2.0", "id": 7, "result": {"data": big_blob}}
        # A full socket buffer blocks the writer until the reader consumes data.
        _, msg = await asyncio.wait_for(
            asyncio.gather(writer.write_message(payload), reader.read_message()),
            timeout=5,
        )
        assert msg is not None
        assert msg.id == 7
        assert msg.result["data"] == big_blob
    finally:
        writer_stream.close()
        reader_side_writer.close()
        await asyncio.wait_for(
            asyncio.gather(
                writer_stream.wait_closed(),
                reader_side_writer.wait_closed(),
                return_exceptions=True,
            ),
            timeout=5,
        )


async def test_stdio_reader_enforces_16mb_general_and_1mb_notification_caps() -> None:
    # 1) General frame exceeding 16 MB fails without needing newline
    sock_a, sock_b = socket.socketpair()
    reader_stream, reader_side_writer = await asyncio.open_connection(sock=sock_a)
    _, writer_stream = await asyncio.open_connection(sock=sock_b)

    reader = StdioFrameReader(reader_stream)
    oversize_chunk = b'{"jsonrpc":"2.0","id":1,"result":{"pad":"' + (b"A" * (MAX_FRAME_BYTES + 128))

    async def feed_oversize() -> None:
        writer_stream.write(oversize_chunk)
        await writer_stream.drain()

    feed_task = asyncio.create_task(feed_oversize())
    try:
        with pytest.raises(FrameTooLargeError) as exc_info:
            await reader.read_message()
        assert exc_info.value.limit_bytes == MAX_FRAME_BYTES
    finally:
        feed_task.cancel()
        await asyncio.gather(feed_task, return_exceptions=True)
        writer_stream.close()
        reader_side_writer.close()
        await asyncio.gather(
            writer_stream.wait_closed(),
            reader_side_writer.wait_closed(),
            return_exceptions=True,
        )

    # 2) Notification > 1 MB fails with is_notification=True, while 1.2 MB tools/list succeeds
    sock_c, sock_d = socket.socketpair()
    r2_stream, r2_side_writer = await asyncio.open_connection(sock=sock_c)
    _, w2_stream = await asyncio.open_connection(sock=sock_d)
    oversize_notif = serialize_jsonrpc(
        {
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {"pad": "P" * MAX_NOTIFICATION_FRAME_BYTES},
        }
    )
    valid_large_resp = serialize_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "result": {"tools": [], "pad": "T" * (1200 * 1024)},
        }
    )

    async def feed_part2() -> None:
        w2_stream.write(oversize_notif + valid_large_resp)
        await w2_stream.drain()

    feed2_task = asyncio.create_task(feed_part2())
    try:
        r2 = StdioFrameReader(r2_stream)

        with pytest.raises(FrameTooLargeError) as notif_exc:
            await r2.read_message()
        assert notif_exc.value.is_notification is True
        assert notif_exc.value.limit_bytes == MAX_NOTIFICATION_FRAME_BYTES

        # Stream remains synchronized after dropping the oversized notification!
        next_msg = await r2.read_message()
        assert next_msg is not None
        assert next_msg.id == 99
        assert len(next_msg.result["pad"]) == 1200 * 1024
        await feed2_task
    finally:
        feed2_task.cancel()
        await asyncio.gather(feed2_task, return_exceptions=True)
        w2_stream.close()
        r2_side_writer.close()
        await asyncio.gather(
            w2_stream.wait_closed(),
            r2_side_writer.wait_closed(),
            return_exceptions=True,
        )


def test_write_diagnostic_outputs_prefixed_line_only_to_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    buf = io.StringIO()
    write_diagnostic("bridge ready", stderr=buf)
    assert buf.getvalue() == "[drongo] bridge ready\n"
    captured = capsys.readouterr()
    assert captured.out == ""
