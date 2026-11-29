"""SSE resume cursors, durable daemon replay and explicit window failures."""

import asyncio
from contextlib import closing

import httpx
import pytest

from drongo.config import DaemonHttpConfig
from drongo.storage import SQLiteWALStateStore
from drongo.storage import sqlite_state
from drongo.transport.remote_http import RemoteEndpoint, RemoteTransportError, RemoteUpstream

from conftest import lock_for_wrap
from daemon_gt_helpers import free_port, http_post, running_daemon, token_of, write_daemon_block
from test_m15_downstream_http import initialize, request


@pytest.mark.parametrize("gone", [False, True])
async def test_gt95_upstream_get_resumes_without_resending_call(gone):
    calls = []

    def response(req):
        calls.append((req.method, req.headers.get("last-event-id"), req.headers.get("mcp-session-id")))
        if req.method == "POST":
            return httpx.Response(200, headers={"content-type": "text/event-stream", "mcp-session-id": "s"},
                                  content=b'id: 11\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n')
        if gone:
            return httpx.Response(410)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=(
            b'id: 11\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n'
            b'id: 12\ndata: {"jsonrpc":"2.0","id":7,"result":{}}\n\n'
        ))

    endpoint = RemoteEndpoint("https://mcp.example", "streamable_http")
    upstream = RemoteUpstream(endpoint)
    async with httpx.AsyncClient(transport=httpx.MockTransport(response)) as client:
        upstream._client = upstream._sse_client = client
        upstream._post_url = endpoint.url
        raw = b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"write"}}'
        if gone:
            with pytest.raises(RemoteTransportError, match="HTTP 410"):
                await upstream._post_once(raw)
        else:
            await upstream._post_once(raw)
            assert (await upstream.frame_reader.read_message()).method == "notifications/progress"
            assert (await upstream.frame_reader.read_message()).id == 7
            assert upstream._incoming.empty()
    assert calls == [("POST", None, None), ("GET", "11", "s")]


async def get_replay(port, path, token, sid, cursor):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                      f"Authorization: Bearer {token}\r\nMcp-Session-Id: {sid}\r\n"
                      f"Last-Event-ID: {cursor}\r\nAccept: text/event-stream\r\n\r\n").encode())
        await writer.drain()
        return await asyncio.wait_for(reader.read(), 5)
    finally:
        writer.close()
        await writer.wait_closed()


async def test_gt95_downstream_replays_after_daemon_restart(sandbox):
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    port = await free_port()
    http = DaemonHttpConfig(enabled=True, bind_port=port)
    write_daemon_block(sandbox, http_enabled=True, http_port=port)
    path = "/mcp/mock"
    async with running_daemon(sandbox, http=http):
        first_token = token_of(sandbox)
        session = await initialize(port, path, first_token)
        other = await initialize(port, path, first_token)
        status, _, original = await http_post(port, path, request("tools/list", 37), token=first_token,
                                              session_id=session, accept="text/event-stream")
        assert status == 200
        anchor, reply = original.split(b"\n\n", 1)
        cursor = anchor.decode().removeprefix("id: ")
        assert reply.startswith(b"id: ") and b'"id": 37' in reply

    async with running_daemon(sandbox, http=http):
        token = token_of(sandbox)
        assert token != first_token
        assert (await get_replay(port, path, first_token, session, cursor)).startswith(b"HTTP/1.1 401")
        assert (await get_replay(port, path, token, other, cursor)).startswith(b"HTTP/1.1 410")
        recovered = await get_replay(port, path, token, session, cursor)
        assert recovered.startswith(b"HTTP/1.1 200")
        assert recovered.split(b"\r\n\r\n", 1)[1] == reply
        assert (await get_replay(port, path, token, session, "1" * 19)).startswith(b"HTTP/1.1 410")


async def test_gt96_evicted_and_expired_cursors_fail_explicitly(sandbox, monkeypatch):
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    port = await free_port()
    http = DaemonHttpConfig(enabled=True, bind_port=port)
    write_daemon_block(sandbox, http_enabled=True, http_port=port)
    async with running_daemon(sandbox, http=http):
        token = token_of(sandbox)
        with closing(SQLiteWALStateStore(sandbox.state_dir)) as store:
            monkeypatch.setattr(sqlite_state, "REPLAY_MAX_EVENTS", 2)
            stream = '["mock","2025-11-25","reply","unit"]'
            first, _ = store.add_replay_event("session", stream, "message", {})
            store.add_replay_event("session", stream, "message", {})
            newest, _ = store.add_replay_event("session", stream, "message", {})
            evicted = await get_replay(port, "/mcp/mock", token, "session", str(first))
            assert evicted.startswith(b"HTTP/1.1 410") and b"replay cursor is unavailable" in evicted
            monkeypatch.setattr(sqlite_state, "REPLAY_TTL_SECONDS", 0)
            expired = await get_replay(port, "/mcp/mock", token, "session", str(newest))
            assert expired.startswith(b"HTTP/1.1 410") and b"replay cursor is unavailable" in expired
