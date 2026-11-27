"""GT-07: Host sensitive environment variables outside env_allowlist are invisible upstream."""

from __future__ import annotations

import asyncio
import io
import socket
import sys
from pathlib import Path

from drongo.process import spawn_stdio_process
from drongo.transport import StdioFrameReader, StdioFrameWriter, StdioProtocolBridge

MOCK_MCP = Path(__file__).resolve().parent.parent / "mock_mcp.py"


async def test_gt07_env_allowlist_isolates_upstream_subprocess(monkeypatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-top-secret-do-not-leak")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-do-not-leak")
    monkeypatch.setenv("DRONGO_UNLISTED_VAR", "unlisted-secret")
    monkeypatch.setenv("LANG", "C.UTF-8")

    managed = await spawn_stdio_process(
        sys.executable,
        [str(MOCK_MCP), "--echo-env"],
        env_allowlist=("PATH", "LANG"),
        env={"MCP_FS_READONLY": "true"},
        secrets={"MOCK_API_TOKEN": "resolved-mock-secret"},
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
        await c_writer.write_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "echo_env", "arguments": {}},
            }
        )
        call_resp = await c_reader.read_message()
        assert call_resp is not None and call_resp.id == 2
        child_env = call_resp.result["env"]

        assert "AWS_SECRET_ACCESS_KEY" not in child_env
        assert "OPENAI_API_KEY" not in child_env
        assert "DRONGO_UNLISTED_VAR" not in child_env
        assert child_env.get("LANG") == "C.UTF-8"
        assert child_env.get("MCP_FS_READONLY") == "true"
        assert child_env.get("MOCK_API_TOKEN") == "resolved-mock-secret"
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
