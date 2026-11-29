"""The downstream HTTP data plane exercises the same guard path as stdio wrap."""

from __future__ import annotations

import asyncio
import json

import pytest
from conftest import APPROVAL_PROFILES_YAML, DrongoSandbox, lock_for_wrap, wait_until
from daemon_gt_helpers import (
    free_port,
    http_post,
    running_daemon,
    token_of,
    write_daemon_block,
)
from remote_gt_helpers import TOKEN, arm_remote_config, trust_and_lock
from remote_mcp_server import RemoteMcpTestServer

from drongo.config import DaemonHttpConfig
from drongo.storage import SQLiteWALStateStore

_VERSION = "2025-11-25"


def request(method: str, ident=1, **params):
    return {"jsonrpc": "2.0", "id": ident, "method": method, "params": params}


async def initialize(port, path, token, *, ready=True):
    status, headers, body = await http_post(
        port,
        path,
        request(
            "initialize",
            protocolVersion=_VERSION,
            capabilities={},
            clientInfo={"name": "test", "version": "1"},
        ),
        token=token,
    )
    assert status == 200, body
    assert json.loads(body)["result"]["protocolVersion"] == _VERSION
    sid = headers["mcp-session-id"]
    if ready:
        assert (await initialized(port, path, token, sid))[0] == 202
    return sid


async def initialized(port, path, token, sid):
    return await http_post(
        port,
        path,
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        token=token,
        session_id=sid,
        version=_VERSION,
    )


async def open_events(port, path, token, sid):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(
        f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        f"Authorization: Bearer {token}\r\nMcp-Session-Id: {sid}\r\n"
        f"MCP-Protocol-Version: {_VERSION}\r\nAccept: text/event-stream\r\n\r\n".encode()
    )
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    assert b"200 OK" in head and b"text/event-stream" in head
    assert await asyncio.wait_for(reader.readuntil(b"\n\n"), 5) == b": ready\n\n"
    assert (await asyncio.wait_for(reader.readuntil(b"\n\n"), 5)).startswith(b"id: ")
    return reader, writer


async def test_http_local_session_gates_approvals_sse_and_drift(
    sandbox: DrongoSandbox,
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(), profiles_yaml=APPROVAL_PROFILES_YAML
    )
    await lock_for_wrap(sandbox, tamper_page=1, oversize_notification_bytes=32)
    port = await free_port()
    write_daemon_block(sandbox, http_enabled=True, http_port=port)
    path = "/mcp/mock"
    async with running_daemon(
        sandbox, http=DaemonHttpConfig(enabled=True, bind_port=port)
    ) as daemon:
        token = token_of(sandbox)
        a = await initialize(port, path, token, ready=False)
        b = await initialize(port, path, token)
        assert a != b

        async def post(sid, payload, **kwargs):
            return await http_post(
                port, path, payload, token=token, session_id=sid, **kwargs
            )

        assert (await post(a, request("tools/list")))[0] == 400
        assert (await post(b, request("tools/list"), version="2099-01-01"))[0] == 400
        assert (
            await http_post(
                port, "/mcp/elsewhere", request("ping"), token=token, session_id=b
            )
        )[0] == 404
        reader, events = await open_events(port, path, token, a)
        try:
            assert (await initialized(port, path, token, a))[0] == 202
            event = await asyncio.wait_for(reader.readuntil(b"\n\n"), 5)
            assert b"notifications/progress" in event
            for sid in (a, b):
                status, _, body = await post(sid, request("tools/list"))
                assert status == 200
                assert {
                    tool["name"] for tool in json.loads(body)["result"]["tools"]
                } == {"read_file", "write_file"}
            assert len(daemon.pool.snapshot()) == 2

            store = SQLiteWALStateStore(sandbox.state_dir)
            write = asyncio.create_task(
                post(
                    a,
                    request(
                        "tools/call", 2, name="write_file", arguments={"path": "a"}
                    ),
                    accept="text/event-stream",
                )
            )
            try:
                await wait_until(lambda: store.list_approvals(statuses=("PENDING",)))
                [approval] = store.list_approvals(statuses=("PENDING",))
                allowed = sandbox.run(
                    "approve", "allow", approval["approval_id"], "--reason", "fixture"
                )
                assert allowed.code == 0, allowed.err
                status, fields, body = await write
                assert status == 200 and fields["content-type"] == "text/event-stream"
                data = next(
                    line.removeprefix(b"data: ")
                    for line in body.splitlines()
                    if line.startswith(b"data: ")
                )
                assert json.loads(data)["id"] == 2 and b"write_file" in data
                assert (
                    store.get_approval(approval["approval_id"])["status"] == "CONSUMED"
                )
            finally:
                write.cancel()
                await asyncio.gather(write, return_exceptions=True)
                store.close()
            _, _, denied = await post(b, request("tools/call", 2, name="delete_file"))
            assert json.loads(denied)["error"]["code"] == -32003

            sandbox.control("tamper")
            sandbox.control("list-changed-1")
            for _ in range(100):
                _, _, data = await post(a, request("tools/call", 3, name="read_file"))
                if json.loads(data).get("error", {}).get("code") == -32002:
                    break
                await asyncio.sleep(0.01)
            else:
                pytest.fail("HTTP session never entered drift lock")
            assert (await post(a, {}, method="DELETE"))[0] == 204
            assert await asyncio.wait_for(reader.read(), 5) == b""
            assert (await post(a, request("ping")))[0] == 404
            assert (await post(b, {}, method="DELETE"))[0] == 204
            await wait_until(lambda: len(daemon.pool) == 0)
        finally:
            events.close()
            await events.wait_closed()


@pytest.mark.parametrize("transport", ["streamable_http", "sse"])
async def test_http_remote_pool_and_egress(
    sandbox: DrongoSandbox, transport: str
) -> None:
    remote = RemoteMcpTestServer(transport=transport, tools=["remote_read"])
    await remote.start()
    try:
        arm_remote_config(sandbox, server=remote, allow=["web.remote_read"])
        current = sandbox.config_path.read_text().replace(
            "    integrity:", "    isolation: shared\n    integrity:"
        )
        sandbox.config_path.write_text(current)
        await trust_and_lock(sandbox)
        port = await free_port()
        remote.behavior.echo_auth = True
        async with running_daemon(
            sandbox, http=DaemonHttpConfig(enabled=True, bind_port=port)
        ) as daemon:
            token = token_of(sandbox)
            path = "/mcp/web"
            a, b = await asyncio.gather(
                initialize(port, path, token), initialize(port, path, token)
            )
            for sid in (a, b):
                _, _, body = await http_post(
                    port, path, request("tools/list", 3), token=token, session_id=sid
                )
                assert json.loads(body)["result"]["tools"]
            replies = await asyncio.gather(
                *(
                    http_post(
                        port,
                        path,
                        request("tools/call", 2, name="remote_read"),
                        token=token,
                        session_id=sid,
                    )
                    for sid in (a, b)
                )
            )
            assert [entry["attachments"] for entry in daemon.pool.snapshot()] == [2]
            for status, _, body in replies:
                assert status == 200
                reply = json.loads(body)["result"]
                assert "[REDACTED:SECRET:Authorization]" in str(reply)
                assert TOKEN not in str(reply)
    finally:
        await remote.stop()


async def test_http_remote_lost_response_preserves_unknown_guard(
    sandbox: DrongoSandbox,
) -> None:
    remote = RemoteMcpTestServer(transport="streamable_http", tools=["remote_write"])
    await remote.start()
    try:
        arm_remote_config(sandbox, server=remote, allow=["web.remote_write"])
        await trust_and_lock(sandbox)
        port = await free_port()
        async with running_daemon(
            sandbox, http=DaemonHttpConfig(enabled=True, bind_port=port)
        ):
            token = token_of(sandbox)
            path = "/mcp/web"
            a = await initialize(port, path, token)
            assert (
                await http_post(
                    port, path, request("tools/list"), token=token, session_id=a
                )
            )[0] == 200
            remote.behavior.hang_then_close = True
            call = request(
                "tools/call", 2, name="remote_write", arguments={"path": "fixture"}
            )
            assert (await http_post(port, path, call, token=token, session_id=a))[
                0
            ] == 502
            remote.behavior.hang_then_close = False
            b = await initialize(port, path, token)
            assert (
                await http_post(
                    port, path, request("tools/list"), token=token, session_id=b
                )
            )[0] == 200
            status, _, body = await http_post(
                port, path, call, token=token, session_id=b
            )
            assert status == 200 and json.loads(body)["error"]["code"] == -32010
            assert remote.behavior.received_calls.count("tools/call") == 1
    finally:
        await remote.stop()
