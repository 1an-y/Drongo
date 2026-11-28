"""Unit tests for `transport/remote_http.py`: Streamable HTTP / legacy SSE transports,
redirect ban, TLS SPKI pinning, and fail-closed transport faults. All servers bind
127.0.0.1 only; TLS uses the committed self-signed fixture certificate."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from remote_mcp_server import CERT_PATH, Behavior, RemoteMcpTestServer, spki_pin
from drongo.transport import (
    RemoteEndpoint,
    RemoteTransportError,
    RemoteUpstream,
    extract_spki_der,
    verify_spki_pin,
)

import base64
import hashlib

_INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "t", "version": "0"},
    },
}


def _endpoint(server: RemoteMcpTestServer, *, transport: str | None = None, **kwargs) -> RemoteEndpoint:
    return RemoteEndpoint(
        url=server.base_url + ("/mcp" if server.transport == "streamable_http" else "/sse"),
        transport=transport or server.transport,
        **kwargs,
    )


# note: secrets belong to RemoteEndpoint, not RemoteUpstream


async def _initialize(up: RemoteUpstream) -> None:
    await up.frame_writer.write_message(dict(_INIT))
    message = await asyncio.wait_for(up.frame_reader.read_message(), 10)
    assert message.error is None
    assert message.result["serverInfo"]["name"] == "remote-test-mcp"


# ------------------------------------------------------------------ happy paths


async def test_streamable_http_json_round_trip_with_session_header() -> None:
    server = RemoteMcpTestServer(transport="streamable_http", tools=["alpha", "beta"])
    await server.start()
    try:
        up = RemoteUpstream(
            _endpoint(server, secrets={"Authorization": "Bearer tok-1"})
        )
        await up.connect()
        await _initialize(up)
        assert up._session_id  # captured from the Mcp-Session-Id response header

        await up.frame_writer.write_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        await asyncio.sleep(0.15)
        await up.frame_writer.write_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        page1 = await asyncio.wait_for(up.frame_reader.read_message(), 10)
        assert [t["name"] for t in page1.result["tools"]] == ["alpha"]
        await up.frame_writer.write_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list",
             "params": {"cursor": page1.result["nextCursor"]}}
        )
        page2 = await asyncio.wait_for(up.frame_reader.read_message(), 10)
        assert [t["name"] for t in page2.result["tools"]] == ["beta"]

        await up.frame_writer.write_message(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "alpha", "arguments": {}}}
        )
        call = await asyncio.wait_for(up.frame_reader.read_message(), 10)
        assert call.result["content"][0]["text"] == "called alpha"
        await up.aclose()
    finally:
        await server.stop()
    # Resolved secrets reached the server as headers, and the session id came back.
    assert server.behavior.received_auth[:1] == ["Bearer tok-1"]
    assert "initialize" in server.behavior.received_calls


async def test_streamable_http_sse_response_shape() -> None:
    server = RemoteMcpTestServer(
        transport="streamable_http", behavior=Behavior(respond_sse=True)
    )
    await server.start()
    try:
        up = RemoteUpstream(_endpoint(server))
        await up.connect()
        await _initialize(up)  # responses arrive as text/event-stream frames
        await up.aclose()
    finally:
        await server.stop()


async def test_legacy_sse_endpoint_discovery_and_get_stream() -> None:
    server = RemoteMcpTestServer(transport="sse", tools=["gamma"])
    await server.start()
    try:
        up = RemoteUpstream(_endpoint(server))
        await up.connect()
        await asyncio.sleep(0.15)  # let the endpoint event arrive
        assert up._post_url is not None
        assert up._post_url.startswith(server.base_url)  # same-origin POST target
        await _initialize(up)
        await up.frame_writer.write_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        listing = await asyncio.wait_for(up.frame_reader.read_message(), 10)
        assert [t["name"] for t in listing.result["tools"]] == ["gamma"]
        await up.aclose()
    finally:
        await server.stop()
    # POSTs went to the discovered endpoint, not the configured URL.
    assert server.behavior.received_calls == ["initialize", "tools/list"]


async def test_get_channel_carries_server_initiated_notifications() -> None:
    server = RemoteMcpTestServer(transport="streamable_http", tools=["keep"])
    await server.start()
    try:
        up = RemoteUpstream(_endpoint(server))
        await up.connect()
        await _initialize(up)
        await asyncio.sleep(0.2)  # the background GET channel connects after initialize
        await server.push_list_changed()
        notification = await asyncio.wait_for(up.frame_reader.read_message(), 10)
        assert notification.method == "notifications/tools/list_changed"
        await up.aclose()
    finally:
        await server.stop()


async def test_get_channel_405_is_tolerated() -> None:
    server = RemoteMcpTestServer(
        transport="streamable_http", behavior=Behavior(allow_get_channel=False)
    )
    await server.start()
    try:
        up = RemoteUpstream(_endpoint(server))
        await up.connect()
        await _initialize(up)
        await asyncio.sleep(0.2)
        # The 405 on GET disables the notification channel without failing the session.
        assert up._failure is None
        await up.frame_writer.write_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        listing = await asyncio.wait_for(up.frame_reader.read_message(), 10)
        assert listing.error is None
        await up.aclose()
    finally:
        await server.stop()


# ------------------------------------------------------------------ hard red lines


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_any_3xx_is_fail_closed_without_following(status: int) -> None:
    server = RemoteMcpTestServer(
        transport="streamable_http", behavior=Behavior(redirect_status=status)
    )
    await server.start()
    try:
        up = RemoteUpstream(_endpoint(server))
        await up.connect()
        await up.frame_writer.write_message(dict(_INIT))
        raw = await asyncio.wait_for(up._incoming.get(), 10)
        assert raw is None  # EOF: the session died
        assert up._failure is not None
        assert "redirect" in str(up._failure) and str(status) in str(up._failure)
        await up.aclose()
    finally:
        await server.stop()
    # The server saw exactly one POST: the redirect was never followed.
    assert server.behavior.received_calls == ["initialize"]


async def test_cross_origin_sse_endpoint_event_is_refused() -> None:
    server = RemoteMcpTestServer(
        transport="sse", behavior=Behavior(sse_endpoint_same_origin=False)
    )
    await server.start()
    try:
        up = RemoteUpstream(_endpoint(server))
        await up.connect()
        await asyncio.sleep(0.3)
        assert "different origin" in str(up._failure)
        assert up._post_url is None  # the hijacked target was never adopted
        with pytest.raises(RemoteTransportError):
            await up.frame_writer.write_message(dict(_INIT))
        await up.aclose()
    finally:
        await server.stop()


# ------------------------------------------------------------------ TLS pinning


async def test_spki_pin_match_and_mismatch() -> None:
    server = RemoteMcpTestServer(transport="streamable_http", tls=True, tools=["secure"])
    await server.start()
    try:
        good = RemoteEndpoint(
            url=server.base_url + "/mcp",
            transport="streamable_http",
            tls_spki_sha256=spki_pin(),
            ca_bundle=str(CERT_PATH),
        )
        up = RemoteUpstream(good)
        await up.connect()
        await _initialize(up)
        await up.aclose()

        bad = RemoteEndpoint(
            url=server.base_url + "/mcp",
            transport="streamable_http",
            tls_spki_sha256="sha256:" + "0" * 64,
            ca_bundle=str(CERT_PATH),
        )
        up2 = RemoteUpstream(bad)
        with pytest.raises(RemoteTransportError, match="SPKI pin mismatch"):
            await up2.connect()
        await up2.aclose()
    finally:
        await server.stop()
    # The mismatching session never sent a single HTTP byte.
    assert server.behavior.received_calls == ["initialize"]


async def test_pin_requires_https_endpoint() -> None:
    server = RemoteMcpTestServer(transport="streamable_http")
    await server.start()
    try:
        endpoint = RemoteEndpoint(
            url=server.base_url + "/mcp",
            transport="streamable_http",
            tls_spki_sha256=spki_pin(),
        )
        up = RemoteUpstream(endpoint)
        with pytest.raises(RemoteTransportError, match="https"):
            await up.connect()
        await up.aclose()
    finally:
        await server.stop()


# ------------------------------------------------------------------ faults


async def test_hang_then_close_fails_the_session_conservatively() -> None:
    server = RemoteMcpTestServer(
        transport="streamable_http", behavior=Behavior(hang_then_close=True)
    )
    await server.start()
    try:
        up = RemoteUpstream(_endpoint(server))
        await up.connect()
        # The POST is accepted for sending; the server closes without answering.
        await up.frame_writer.write_message(dict(_INIT))
        raw = await asyncio.wait_for(up._incoming.get(), 10)
        assert raw is None
        assert up._failure is not None
        # A later submit is refused (the ledger stays DISPATCHED upstream of this layer).
        with pytest.raises(RemoteTransportError):
            await up.frame_writer.write_message(dict(_INIT))
        await up.aclose()
    finally:
        await server.stop()
    assert server.behavior.received_calls == ["initialize"]  # the POST did reach upstream


async def test_http_5xx_is_fail_closed() -> None:
    server = RemoteMcpTestServer(
        transport="streamable_http", behavior=Behavior(post_error_status=500)
    )
    await server.start()
    try:
        up = RemoteUpstream(_endpoint(server))
        await up.connect()
        await up.frame_writer.write_message(dict(_INIT))
        raw = await asyncio.wait_for(up._incoming.get(), 10)
        assert raw is None
        assert "500" in str(up._failure)
        await up.aclose()
    finally:
        await server.stop()


# ------------------------------------------------------------------ SPKI helpers


def test_extract_spki_der_matches_openssl_view() -> None:
    pem = CERT_PATH.read_text()
    der = base64.b64decode(
        "".join(l for l in pem.splitlines() if l and not l.startswith("-----"))
    )
    spki = extract_spki_der(der)
    digest = f"sha256:{hashlib.sha256(spki).hexdigest()}"
    assert digest == spki_pin()
    verify_spki_pin(der, digest)  # no raise
    with pytest.raises(Exception, match="pin mismatch"):
        verify_spki_pin(der, "sha256:" + "1" * 64)
