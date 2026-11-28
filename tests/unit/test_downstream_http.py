"""HTTP transport guards around the frame-based session runner."""

import asyncio

import pytest

from drongo.protocol import parse_jsonrpc_bytes
from drongo.transport.downstream_http import DownstreamHttp, HttpSession


async def inert(_name, frames) -> int:
    while True:
        await frames.read_message()


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({"host": "127.0.0.1:4060"}, 401),
        ({"host": "127.0.0.1:4060", "authorization": "Bearer different"}, 401),
        (
            {
                "host": "localhost:4060",
                "authorization": "Bearer test",
                "origin": "null",
            },
            None,
        ),
        (
            {
                "host": "localhost:4060",
                "authorization": "Bearer test",
                "origin": "http://localhost:4061",
            },
            403,
        ),
    ],
)
def test_boundary_checks_all_methods_before_dispatch(
    headers: dict, status: int | None
) -> None:
    server = DownstreamHttp("test", inert, lambda _: True)
    assert server.boundary_status(headers) == status


async def test_frame_replies_preserve_id_types_and_pending_slots() -> None:
    session = HttpSession("mock", inert)
    try:
        number = parse_jsonrpc_bytes(b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
        string = parse_jsonrpc_bytes(b'{"jsonrpc":"2.0","id":"1","method":"ping"}')
        first = session.submit(number)
        second = session.submit(string)
        with pytest.raises(ValueError, match="duplicate pending"):
            session.submit(number)
        await session.write_message(
            {"jsonrpc": "2.0", "id": "1", "result": {"ok": True}}
        )
        assert (await second)["id"] == "1" and not first.done()
    finally:
        await session.terminate()
    assert first.cancelled()


async def test_idle_http_session_is_reaped_after_pending_requests_finish() -> None:
    http = DownstreamHttp("test", inert, lambda _: True)
    session = HttpSession("mock", inert)
    http.sessions[session.id] = session
    try:
        pending = session.submit(
            parse_jsonrpc_bytes(b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
        )
        await http.reap(0)
        assert session.id in http.sessions
        await session.write_message({"jsonrpc": "2.0", "id": 1, "result": {}})
        assert await pending
        await asyncio.sleep(0)
        await http.reap(0)
        assert not http.sessions and session.task.done()
    finally:
        await http.close()
