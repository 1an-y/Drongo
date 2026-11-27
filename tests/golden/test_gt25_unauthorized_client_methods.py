"""GT-25: Unauthorized client methods return -32008 locally and never reach upstream."""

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


async def test_gt25_disallowed_resources_and_prompts_blocked_locally(tmp_path: Path) -> None:
    record_file = tmp_path / "upstream_record.jsonl"

    managed = await spawn_stdio_process(
        sys.executable,
        [
            str(MOCK_MCP),
            "--advertise-extra-capabilities",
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
        # 1) initialize prunes resources/prompts/completions/experimental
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
        assert set(init_resp.result["capabilities"]) == {"tools", "logging"}

        # 2) Unauthorized client methods all return -32008 locally
        blocked_requests = [
            (2, "resources/read", {"uri": "file:///etc/passwd"}),
            (3, "resources/list", {}),
            (4, "resources/templates/list", {}),
            (5, "resources/subscribe", {"uri": "file:///tmp/x"}),
            (6, "prompts/list", {}),
            (7, "prompts/get", {"name": "secret_prompt"}),
            ("req-8", "custom/forbidden", {}),
        ]
        for req_id, method, params in blocked_requests:
            await c_writer.write_message(
                {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
            )
            resp = await asyncio.wait_for(c_reader.read_message(), timeout=2.0)
            assert resp is not None
            assert resp.id == req_id
            assert resp.error is not None
            assert resp.error["code"] == -32008

        # Confirm ping reaches upstream after blocked calls so ordering is flushed
        await c_writer.write_message({"jsonrpc": "2.0", "id": 99, "method": "ping"})
        ping_resp = await asyncio.wait_for(c_reader.read_message(), timeout=2.0)
        assert ping_resp is not None and ping_resp.id == 99

        records = [
            json.loads(line)
            for line in record_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        upstream_methods = [rec["message"].get("method") for rec in records]
        assert upstream_methods == ["initialize", "ping"]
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
