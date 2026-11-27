"""GT-23: Full bidirectional Request ID translation prevents collisions and cross-talk."""

from __future__ import annotations

import asyncio
import io
import socket
import sys
from pathlib import Path

from drongo.process import spawn_stdio_process
from drongo.transport import StdioFrameReader, StdioFrameWriter, StdioProtocolBridge

MOCK_MCP = Path(__file__).resolve().parent.parent / "mock_mcp.py"


async def test_gt23_concurrent_colliding_and_prefixed_ids_isolated() -> None:
    managed = await spawn_stdio_process(
        sys.executable,
        [
            str(MOCK_MCP),
            "--delay-method",
            "ping:60",
            "--delay-method",
            "tools/list:35",
            "--delay-method",
            "tools/call:10",
        ],
        env_allowlist=("PATH",),
    )
    assert managed.stdout is not None and managed.stdin is not None

    c_sock, b_sock = socket.socketpair()
    c_reader_raw, c_writer_raw = await asyncio.open_connection(sock=c_sock)
    b_reader_raw, b_writer_raw = await asyncio.open_connection(sock=b_sock)
    stderr_buf = io.StringIO()

    bridge = StdioProtocolBridge(
        client_reader=StdioFrameReader(b_reader_raw),
        client_writer=StdioFrameWriter(b_writer_raw),
        upstream_reader=StdioFrameReader(managed.stdout),
        upstream_writer=StdioFrameWriter(managed.stdin),
        stderr=stderr_buf,
    )
    bridge.start()

    c_reader = StdioFrameReader(c_reader_raw)
    c_writer = StdioFrameWriter(c_writer_raw)

    try:
        await c_writer.write_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}},
            }
        )
        init_resp = await c_reader.read_message()
        assert init_resp is not None and init_resp.id == 1

        await c_writer.write_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )

        # Concurrently fire colliding int/str IDs, __drongo_* IDs, and an internal probe!
        internal_task = asyncio.create_task(
            bridge.send_internal_request("tools/list", purpose="gt23_probe")
        )
        await c_writer.write_message({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        await c_writer.write_message({"jsonrpc": "2.0", "id": "1", "method": "ping"})
        await c_writer.write_message(
            {
                "jsonrpc": "2.0",
                "id": "__drongo_1",
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"tag": "pfx1"}},
            }
        )
        await c_writer.write_message(
            {
                "jsonrpc": "2.0",
                "id": "__drongo_2",
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"tag": "pfx2"}},
            }
        )

        client_responses = []
        for _ in range(4):
            msg = await asyncio.wait_for(c_reader.read_message(), timeout=3.0)
            assert msg is not None
            client_responses.append(msg)

        internal_resp = await asyncio.wait_for(internal_task, timeout=3.0)
        assert "tools" in internal_resp.result

        by_typed_id = {(type(m.id), m.id): m for m in client_responses}
        assert len(by_typed_id) == 4
        assert (int, 1) in by_typed_id
        assert (str, "1") in by_typed_id
        assert (str, "__drongo_1") in by_typed_id
        assert (str, "__drongo_2") in by_typed_id

        assert by_typed_id[(str, "__drongo_1")].result["arguments"] == {"tag": "pfx1"}
        assert by_typed_id[(str, "__drongo_2")].result["arguments"] == {"tag": "pfx2"}
        # Upstream saw distinct monotonic integer IDs, never client's colliding/prefixed IDs
        upstream_seen = {
            by_typed_id[(int, 1)].result["echo_id"],
            by_typed_id[(str, "1")].result["echo_id"],
            by_typed_id[(str, "__drongo_1")].result["upstream_id_seen"],
            by_typed_id[(str, "__drongo_2")].result["upstream_id_seen"],
        }
        assert all(type(uid) is int for uid in upstream_seen)
        assert len(upstream_seen) == 4
    finally:
        c_writer_raw.close()
        b_writer_raw.close()
        await asyncio.gather(
            c_writer_raw.wait_closed(),
            b_writer_raw.wait_closed(),
            return_exceptions=True,
        )
        await bridge.close()
        await managed.terminate_process_group()
