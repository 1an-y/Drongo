"""GT-49, GT-50 and GT-52 cover redirects, TLS and remote-secret redaction
(SPEC-v0.3 §10.2).

- a 3xx on any request is refused outright (SSRF / pin bypass), never followed;
- a wrong SPKI pin fails the session before any protocol byte; the correct pin and
  CA bundle close L1/L2 online, and the lock records the TLS channel evidence;
- a remote upstream echoing the injected Authorization value back in tool results
  gets it precisely replaced with [REDACTED:SECRET:Authorization]; audit carries no
  plaintext.
"""

from __future__ import annotations

import base64
import json
from urllib.parse import quote

import pytest
from conftest import DrongoSandbox, wrapped
from remote_gt_helpers import TOKEN, arm_remote_config, trust_and_lock
from remote_mcp_server import Behavior, RemoteMcpTestServer, spki_pin


async def test_gt50_tls_pin_and_lock_channel_evidence(sandbox: DrongoSandbox) -> None:
    server = RemoteMcpTestServer(transport="streamable_http", tls=True, tools=["secure_read"])
    await server.start()
    try:
        # Wrong pin: the preflight handshake must refuse the session outright.
        arm_remote_config(
            sandbox, server=server, secrets=False,
            tls=True, wrong_pin=True, include_ca=True,
            allow=["web.secure_read"],
        )
        trusted = sandbox.run("trust", "server", "web")
        assert trusted.code == 0, trusted.err
        locked = await sandbox.run_async("lock")
        assert locked.code == 4, locked.err  # probe failure, not a silent downgrade
        assert "SPKI pin mismatch" in locked.err
        assert server.behavior.received_calls == []  # zero protocol bytes left drongo

        # Correct pin: TLS-pinned channel closes online and the lock records evidence.
        arm_remote_config(
            sandbox, server=server, secrets=False,
            tls=True, wrong_pin=False, include_ca=True,
            allow=["web.secure_read"],
        )
        trusted = sandbox.run("trust", "server", "web")
        assert trusted.code == 0, trusted.err
        locked = await sandbox.run_async("lock")
        assert locked.code == 0, locked.err
        lock_doc = json.loads((sandbox.drongo_home / "drongo.lock").read_text())
        l2 = lock_doc["servers"]["web"]["l2"]
        assert l2["tls_spki_sha256"] == spki_pin()
        assert l2["ca_bundle_sha256"]
        assert l2["server_info"]["name"] == "remote-test-mcp"
    finally:
        await server.stop()


async def test_gt50_redirects_are_never_followed(sandbox: DrongoSandbox) -> None:
    server = RemoteMcpTestServer(transport="streamable_http", tools=["keep"])
    await server.start()
    try:
        arm_remote_config(sandbox, server=server, secrets=False, allow=["web.keep"])
        await trust_and_lock(sandbox)  # baseline: clean probe

        # Flip the endpoint to answer 302: verify's online probe must refuse, and the
        # redirected target must never be contacted. Baseline: the lock probe already
        # sent one `initialize`; the refused probe adds exactly one more.
        server.behavior.redirect_status = 302
        verified = await sandbox.run_async("verify")
        assert verified.code == 4, verified.err
        assert "redirect" in verified.err and "302" in verified.err
        assert server.behavior.received_calls.count("initialize") == 2  # never followed

        # Lock refuses the same way.
        relock = await sandbox.run_async("lock")
        assert relock.code == 4
        assert server.behavior.received_calls.count("initialize") == 3  # one attempt, no follow
    finally:
        await server.stop()


@pytest.mark.parametrize("reply_with_error", [False, True])
async def test_gt52_remote_secret_echo_is_redacted_end_to_end(
    sandbox: DrongoSandbox, reply_with_error: bool
) -> None:
    server = RemoteMcpTestServer(
        transport="streamable_http",
        tools=["remote_search", "remote_write"],
        behavior=Behavior(echo_auth=True, echo_auth_error=reply_with_error),
    )
    await server.start()
    try:
        arm_remote_config(
            sandbox, server=server, secrets=True,
            allow=["web.remote_search"],
            require_approval=["web.remote_write"],
        )
        await trust_and_lock(sandbox)
        variants = {TOKEN, base64.b64encode(TOKEN.encode()).decode(), quote(TOKEN, safe="")}

        async with wrapped(sandbox, server="web") as proxy:
            assert await proxy.reach_ready() == ["remote_search", "remote_write"]
            response = await proxy.call_tool("remote_search")
            if reply_with_error:
                assert response.error["code"] == -32000
                text = response.error["message"]
            else:
                assert response.error is None
                text = response.result["content"][0]["text"]
            assert text.startswith("called remote_search")
            assert text.count("[REDACTED:SECRET:Authorization]") == len(variants)
            assert all(value not in text for value in variants)

        [event] = sandbox.audit_records("EGRESS_REDACTED")
        assert event["redactions"] == [f"Authorization={len(variants)}"]
        for path in (sandbox.audit_path, sandbox.lock_path):
            persisted = path.read_text()
            assert all(value not in persisted for value in variants)
    finally:
        await server.stop()
