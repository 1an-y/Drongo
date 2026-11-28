"""GT-50: redirect ban, TLS SPKI pinning, and remote-secret egress redaction
(SPEC-v0.3 §10.2).

- a 3xx on any request is refused outright (SSRF / pin bypass), never followed;
- a wrong SPKI pin fails the session before any protocol byte; the correct pin and
  CA bundle close L1/L2 online, and the lock records the TLS channel evidence;
- a remote upstream echoing the injected Authorization value back in tool results
  gets it precisely replaced with [REDACTED:SECRET:Authorization]; audit carries no
  plaintext.
"""

from __future__ import annotations

import asyncio
import json

from conftest import DrongoSandbox, wrapped
from remote_mcp_server import RemoteMcpTestServer
from remote_gt_helpers import TOKEN, arm_remote_config, trust_and_lock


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
        assert l2["tls_spki_sha256"] == l2["tls_spki_sha256"] and l2["tls_spki_sha256"]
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


async def test_gt50_remote_secret_echo_is_redacted_end_to_end(sandbox: DrongoSandbox) -> None:
    server = RemoteMcpTestServer(
        transport="streamable_http",
        tools=["remote_search", "remote_write"],
        behavior=__import__("remote_mcp_server", fromlist=["Behavior"]).Behavior(echo_auth=True),
    )
    await server.start()
    try:
        arm_remote_config(
            sandbox, server=server, secrets=True,
            allow=["web.remote_search"],
            require_approval=["web.remote_write"],
        )
        await trust_and_lock(sandbox)

        async with wrapped(sandbox, server="web") as proxy:
            # Since M09, tools/list exposes ALLOW and REQUIRE_APPROVAL tools alike.
            tools = await proxy.reach_ready()
            assert tools == ["remote_search", "remote_write"]
            response = await proxy.call_tool("remote_search")
            assert response.error is None
            text = response.result["content"][0]["text"]
            # The upstream echoed `auth=Bearer super-secret-remote-token-42`; the client
            # sees only the masked form.
            assert TOKEN not in text
            assert "[REDACTED:SECRET:Authorization]" in text
            assert text.startswith("called remote_search")

        # The audit stream documents the redaction by variable name only.
        events = sandbox.audit_records("EGRESS_REDACTED")
        assert events and events[0]["redactions"] == ["Authorization=1"]
        audit_text = (sandbox.state_dir / "audit.jsonl").read_text()
        assert TOKEN not in audit_text
    finally:
        await server.stop()
