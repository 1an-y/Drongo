"""GT-54: the optional loopback HTTP endpoint of drongod (SPEC-v0.3 §10.3).

Off by default (no listener, no token file); when enabled: Bearer-token only
(256-bit, drongod.token 0600, rotated every start), loopback-only Host, and
null/same-origin Origin — everything else gets 401/403. An unknown Mcp-Session-Id
is 404. Binding a non-loopback address was already refused at config load (GT-46).
"""

from __future__ import annotations

import json

import pytest
from conftest import DrongoSandbox
from daemon_gt_helpers import (
    assert_private,
    free_port,
    http_post,
    running_daemon,
    token_of,
    write_daemon_block,
)

from drongo.cli.daemon import TOKEN_FILENAME
from drongo.config import DaemonHttpConfig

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


async def test_gt54_http_endpoint_is_off_by_default(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    async with running_daemon(sandbox) as daemon:
        assert daemon._http_server is None
        assert token_of(sandbox) is None  # no token file: the endpoint never opened


async def test_gt54_http_boundary_auth_host_origin_and_sessions(
    sandbox: DrongoSandbox,
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    port = await free_port()
    write_daemon_block(sandbox, http_enabled=True, http_port=port)

    async with running_daemon(
        sandbox,
        http=DaemonHttpConfig(enabled=True, bind_host="127.0.0.1", bind_port=port),
    ):
        token = token_of(sandbox)
        assert token is not None and len(token) == 64  # 256 bits, hex
        assert_private(sandbox.state_dir / TOKEN_FILENAME, file_mode=0o600)

        target = "/mcp/mock"
        # 1) Missing or wrong Bearer token: 401 before anything else is evaluated.
        status, _, _ = await http_post(port, target, _INIT)
        assert status == 401
        status, _, _ = await http_post(port, target, _INIT, token="deadbeef")
        assert status == 401

        # 2) Forged Host (DNS rebinding): 403 even with the valid token.
        status, _, _ = await http_post(
            port, target, _INIT, token=token, host="rebind.example.net"
        )
        assert status == 403

        # 3) Cross-origin browser context: 403; the explicit "null" origin passes.
        status, _, _ = await http_post(
            port, target, _INIT, token=token, origin="http://rebind.example.net"
        )
        assert status == 403
        status, _, _ = await http_post(port, target, _INIT, token=token, origin="null")
        assert status == 200

        # 4) Happy path: initialize mints a session id; a request without it is 404.
        status, headers, body = await http_post(port, target, _INIT, token=token)
        assert status == 200 and json.loads(body)["id"] == _INIT["id"]
        session_id = headers.get("mcp-session-id")
        assert session_id

        status, _, _ = await http_post(
            port, target, {"jsonrpc": "2.0", "id": 2, "method": "ping"}, token=token
        )
        assert status == 404
        status, _, _ = await http_post(
            port, target, _INIT, token=token, session_id=session_id
        )
        assert status == 400

        authority = f"localhost:{port}"
        for origin in (
            f"http://localhost:{port + 1}",
            f"http://127.0.0.1:{port}",
            f"https://{authority}",
        ):
            status, _, _ = await http_post(
                port, target, _INIT, token=token, host=authority, origin=origin
            )
            assert status == 403
        status, second, _ = await http_post(
            port,
            target,
            _INIT,
            token=token,
            host=authority,
            origin=f"http://{authority}",
        )
        assert status == 200 and second["mcp-session-id"] != session_id
        status, _, _ = await http_post(
            port, target, _INIT, token=token, session_id="unknown"
        )
        assert status == 404

    # 5) Token rotation: the next start invalidates the old token.
    old_token = token
    async with running_daemon(
        sandbox,
        http=DaemonHttpConfig(enabled=True, bind_host="127.0.0.1", bind_port=port),
    ):
        new_token = token_of(sandbox)
        assert new_token is not None and new_token != old_token
        status, _, _ = await http_post(port, target, _INIT, token=old_token)
        assert status == 401
        status, _, _ = await http_post(port, target, _INIT, token=new_token)
        assert status == 200


@pytest.mark.parametrize("enabled", [True, False])
async def test_gt54_daemon_rejects_non_loopback_bind(
    sandbox: DrongoSandbox, enabled: bool
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    write_daemon_block(sandbox, http_enabled=True, http_port=await free_port())
    config = sandbox.config_path.read_text().replace("127.0.0.1", "0.0.0.0")
    sandbox.config_path.write_text(
        config.replace("enabled: true", f"enabled: {str(enabled).lower()}")
    )
    result = await sandbox.run_async("daemon", "start")
    assert result.code == 3
