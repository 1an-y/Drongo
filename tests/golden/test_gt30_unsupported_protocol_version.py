"""GT-30: Unsupported negotiated protocolVersion is rejected with -32009."""

from __future__ import annotations

import asyncio
import io
import json
import socket
import sys
from pathlib import Path

from drongo.process import spawn_stdio_process
from drongo.transport import StdioFrameReader, StdioFrameWriter, StdioProtocolBridge

MOCK_MCP = Path(__file__).resolve().parent.parent / "mock_mcp.py"


async def test_gt30_unsupported_protocol_version_returns_32009(tmp_path: Path) -> None:
    record_file = tmp_path / "version_record.jsonl"

    managed = await spawn_stdio_process(
        sys.executable,
        [
            str(MOCK_MCP),
            "--protocol-version",
            "2026-07-28",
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
                "id": "init-1",
                "method": "initialize",
                "params": {"protocolVersion": "2026-07-28", "capabilities": {}},
            }
        )
        init_resp = await asyncio.wait_for(c_reader.read_message(), timeout=2.0)
        assert init_resp is not None
        assert init_resp.id == "init-1"
        assert init_resp.error is not None
        assert init_resp.error["code"] == -32009
        assert bridge.handshake_ok is False
        assert bridge.handshake_rejected is True

        # Subsequent tools/call must also be blocked with -32009 without hitting upstream
        await c_writer.write_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {}},
            }
        )
        call_resp = await asyncio.wait_for(c_reader.read_message(), timeout=2.0)
        assert call_resp is not None and call_resp.id == 2
        assert call_resp.error is not None
        assert call_resp.error["code"] == -32009

        records = [
            json.loads(line)
            for line in record_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert [r["message"]["method"] for r in records] == ["initialize"]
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
