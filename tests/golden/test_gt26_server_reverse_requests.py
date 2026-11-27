"""GT-26: Server-to-client reverse requests are rejected directly back upstream (-32008)."""

from __future__ import annotations

import asyncio
import io
import json
import socket
import sys
import time
from pathlib import Path

from drongo.process import spawn_stdio_process
from drongo.transport import StdioFrameReader, StdioFrameWriter, StdioProtocolBridge

MOCK_MCP = Path(__file__).resolve().parent.parent / "mock_mcp.py"


async def test_gt26_server_reverse_requests_rejected_and_never_forwarded(tmp_path: Path) -> None:
    record_file = tmp_path / "reverse_record.jsonl"

    managed = await spawn_stdio_process(
        sys.executable,
        [
            str(MOCK_MCP),
            "--reverse-requests",
            "sampling/createMessage,elicitation/create,roots/list",
            "--record-file",
            str(record_file),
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

        # Wait until upstream records all 3 rejected responses from the proxy
        deadline = time.monotonic() + 3.0
        upstream_responses = []
        while time.monotonic() < deadline:
            if record_file.exists():
                entries = [
                    json.loads(line)
                    for line in record_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                upstream_responses = [e["message"] for e in entries if e["event"] == "response"]
                if len(upstream_responses) == 3:
                    break
            await asyncio.sleep(0.02)

        assert len(upstream_responses) == 3
        assert {r["id"] for r in upstream_responses} == {"srv-rev-1", "srv-rev-2", "srv-rev-3"}
        assert all(r["error"]["code"] == -32008 for r in upstream_responses)

        # Verify client only receives its own ping response (0 reverse requests leaked to client)
        await c_writer.write_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        ping_resp = await asyncio.wait_for(c_reader.read_message(), timeout=2.0)
        assert ping_resp is not None and ping_resp.id == 2
        assert ping_resp.result["ok"] is True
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
