"""M04 acceptance: live session behaviors of `drongo wrap` and the audit command.

Covers strict mode, verification timeouts with process-group reclamation, the protocol
whitelist and method matrix as seen through the proxy, cleanup on client disconnect,
stdout purity of the real CLI subprocess, `drongo audit`, and the legacy `drongo hub` notice.
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import stat
import sys
import time
from typing import Any

import pytest

from conftest import error_code, hold_tools_list, lock_for_wrap, start_wrap, wait_until, wrapped
from drongo.runtime import RuntimeState
from drongo.storage import REDACTED, AuditSink

WRAP_BOOTSTRAP = "from drongo.cli import main; main()"
REVERSE_METHODS = {"sampling/createMessage", "elicitation/create"}


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


# -- strict mode and timeouts --------------------------------------------------


async def test_strict_mode_locks_on_list_changed_without_reverifying(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(), on_list_changed="strict")
    await lock_for_wrap(sandbox)

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file"]
        probes = len(sandbox.recorded_requests("tools/list"))

        sandbox.control("list-changed-1")
        await wait_until(lambda: proxy.state is RuntimeState.DRIFT_LOCKED, what="strict mode to lock")

        assert len(sandbox.recorded_requests("tools/list")) == probes  # no re-verification at all
        assert error_code(await proxy.call_tool("read_file")) == -32002

    assert proxy.exit_code == 0
    assert [record["action"] for record in sandbox.audit_records("LIST_CHANGED")] == ["drift_locked"]
    assert "strict mode" in sandbox.audit_records("LOCK_DRIFT")[0]["reason"]


async def test_verification_timeout_reclaims_the_upstream_and_keeps_serving(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(), probe_timeout_ms=300)
    await lock_for_wrap(sandbox)
    hold_tools_list(sandbox)  # the first tools/list is never released
    spawn_log.clear()

    async with wrapped(sandbox) as proxy:
        await proxy.initialize()
        await proxy.initialized()
        started = time.monotonic()
        listed = await proxy.list_tools(timeout=5)
        elapsed_ms = (time.monotonic() - started) * 1000.0

        assert error_code(listed) == -32005
        assert elapsed_ms < 300 + 1500
        assert proxy.state is RuntimeState.DRIFT_LOCKED
        assert len(spawn_log) == 1 and not _pid_alive(spawn_log[0].pid)  # upstream process group reclaimed
        # The upstream is gone, but the session keeps answering the client locally.
        assert error_code(await proxy.call_tool("read_file")) == -32002
        assert error_code(await proxy.list_tools()) == -32002

    assert proxy.exit_code == 0
    timed_out = sandbox.audit_records("UPSTREAM_TIMEOUT")
    assert timed_out[0]["code"] == -32005 and timed_out[0]["details"] == {"timeout_ms": 300}
    assert [record.get("method") for record in sandbox.audit_records("LOCK_DRIFT")] == ["tools/call", "tools/list"]
    assert sandbox.audit_records("VERIFY_OK") == []


async def test_client_disconnect_during_verification_reclaims_the_upstream(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())  # probe_timeout_ms = 3000
    # The mock ignores stdin EOF: only the proxy's explicit reclamation can stop it.
    await lock_for_wrap(sandbox, ignore_stdin_eof=True)
    hold_tools_list(sandbox)
    spawn_log.clear()

    proxy = await start_wrap(sandbox)
    await proxy.initialize()
    await proxy.initialized()
    await wait_until(lambda: 1 in sandbox.held_tools_list(), what="the held verification")
    upstream_pid = spawn_log[-1].pid
    assert _pid_alive(upstream_pid)

    assert await proxy.finish() == 0  # the client goes away long before the probe timeout
    await wait_until(lambda: not _pid_alive(upstream_pid), what="the upstream process group to be reclaimed")
    assert sandbox.audit_records("SESSION_CLOSED")[-1]["state"] == "CLOSED"


# -- protocol whitelist and method matrix, as seen through the proxy ------------


async def test_unsupported_protocol_version_never_becomes_ready(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    sandbox.set_behavior(protocol_version="2026-07-28")
    sandbox.clear_record()

    async with wrapped(sandbox) as proxy:
        handshake = await proxy.initialize()
        assert error_code(handshake) == -32009
        await proxy.initialized()
        assert error_code(await proxy.call_tool("read_file")) == -32009
        assert error_code(await proxy.list_tools()) == -32009
        assert proxy.state is RuntimeState.STARTING

    assert proxy.exit_code == 0
    assert sandbox.recorded_requests("tools/list") == []  # nothing was ever verified
    assert sandbox.audit_records("PROTOCOL_REJECTED")[0]["version"] == "2026-07-28"


async def test_method_matrix_is_enforced_and_audited_by_the_proxy(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox, reverse_requests="sampling/createMessage,elicitation/create")
    sandbox.clear_record()

    async with wrapped(sandbox) as proxy:
        await proxy.initialize()
        await proxy.initialized()
        assert (await proxy.list_tools()).error is None
        assert error_code(await proxy.request("resources/read", {"uri": "x"})) == -32003
        assert error_code(await proxy.request("prompts/get", {"name": "p"})) == -32003
        # The mock's reverse requests were refused upstream and never forwarded to the client.
        assert sorted(entry["error"]["code"] for entry in sandbox.recorded("response")) == [-32008, -32008]
        assert not any(message.method in REVERSE_METHODS for message in proxy.notifications)
        assert proxy.unmatched == []

    assert proxy.exit_code == 0
    blocked = sandbox.audit_records("METHOD_BLOCKED")
    assert sorted(record["method"] for record in blocked) == sorted(REVERSE_METHODS)
    assert {record["direction"] for record in blocked} == {"server_to_client"}
    assert {record["method"] for record in sandbox.audit_records("POLICY_DENIED")} == {"resources/read", "prompts/get"}
    assert all(record["outcome"] == "DENIED" and record["code"] == -32008 for record in blocked)


async def test_live_session_writes_a_private_ordered_audit_trail(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)

    async with wrapped(sandbox) as proxy:
        await proxy.reach_ready()
        await proxy.call_tool("read_file")
        await proxy.call_tool("delete_file")

    assert proxy.exit_code == 0
    assert stat.S_IMODE(sandbox.state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(sandbox.audit_path.stat().st_mode) == 0o600
    events = [record["event"] for record in sandbox.audit_records()]
    assert events == [
        "SESSION_START", "VERIFY_OK", "TOOL_CALL_ALLOWED", "POLICY_DENIED", "SESSION_CLOSED",
    ]
    assert sandbox.audit_records("SESSION_START")[0]["mode"] == "live"
    assert sandbox.audit_records("SESSION_CLOSED")[0]["state"] == "CLOSED"


# -- the real CLI as a subprocess: stdout carries JSON-RPC frames only --------------


async def _spawn_cli(sandbox, *argv: str):
    return await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        WRAP_BOOTSTRAP,
        *argv,
        env=dict(sandbox.env),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
        limit=16 * 1024 * 1024,
    )


async def _send(proc, payload: dict[str, Any]) -> None:
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(payload).encode("utf-8") + b"\n")
    await proc.stdin.drain()


async def _read_response(proc, request_id: int) -> dict[str, Any]:
    """Read raw stdout lines until the response arrives; every line must be a JSON-RPC frame."""
    assert proc.stdout is not None
    while True:
        line = await asyncio.wait_for(proc.stdout.readline(), timeout=10)
        assert line, "wrap closed stdout before answering"
        assert line.endswith(b"\n") and not line.startswith(b"[drongo")  # no diagnostic bytes on stdout
        frame = json.loads(line)
        assert frame.get("jsonrpc") == "2.0"
        if frame.get("id") == request_id and "method" not in frame:
            return frame


async def test_cli_subprocess_stdout_is_pure_jsonrpc_and_exits_with_the_client(sandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    proc = await _spawn_cli(sandbox, "wrap", "mock", "--profile", "coding")
    stderr_task = asyncio.create_task(proc.stderr.read())
    try:
        await _send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}}})
        handshake = await _read_response(proc, 1)
        assert handshake["result"]["protocolVersion"] == "2025-11-25"
        await _send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        await _send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        listed = await _read_response(proc, 2)
        assert [tool["name"] for tool in listed["result"]["tools"]] == ["read_file", "write_file"]
        assert "nextCursor" not in listed["result"]
        await _send(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_file"}})
        assert (await _read_response(proc, 3))["error"]["code"] == -32003

        assert proc.stdin is not None
        proc.stdin.close()  # the client closes: wrap exits 0 and takes the upstream with it
        assert await asyncio.wait_for(proc.wait(), timeout=10) == 0
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    stderr_text = (await stderr_task).decode("utf-8", errors="replace")
    for line in filter(None, stderr_text.splitlines()):
        assert line.startswith("[drongo]"), line  # diagnostics only ever reach stderr
    assert "SESSION_CLOSED" in [record["event"] for record in sandbox.audit_records()]


async def test_cli_subprocess_undefined_server_exits_3_with_clean_stdout(sandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    proc = await _spawn_cli(sandbox, "wrap", "ghost")
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)

    assert proc.returncode == 3
    assert stdout == b""
    assert b"is not defined in drongo.yaml" in stderr


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
async def test_cli_subprocess_terminated_by_a_signal_still_reclaims_the_upstream(sandbox, signum) -> None:
    """A client that kills wrap with a signal must not leave the upstream orphaned.

    The mock ignores stdin EOF on purpose: it stays alive until it is reclaimed, so a
    proxy that died without reclaiming would leave it running.
    """
    upstream_pid_file = sandbox.root / "upstream.pid"
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox, pid_file=str(upstream_pid_file), ignore_stdin_eof=True)
    proc = await _spawn_cli(sandbox, "wrap", "mock")
    stderr_task = asyncio.create_task(proc.stderr.read())
    try:
        await _send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}}})
        await _read_response(proc, 1)
        await _send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        await _send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        await _read_response(proc, 2)
        upstream_pid = int(upstream_pid_file.read_text(encoding="utf-8"))
        assert _pid_alive(upstream_pid)

        proc.send_signal(signum)
        assert await asyncio.wait_for(proc.wait(), timeout=10) == 0
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()

    try:
        await wait_until(lambda: not _pid_alive(upstream_pid), timeout=3, what="the upstream to be reclaimed")
    finally:
        if _pid_alive(upstream_pid):  # never leak the stand-in upstream from a failing test
            os.kill(upstream_pid, signal.SIGKILL)
    stderr_text = (await stderr_task).decode("utf-8", errors="replace")
    assert "termination signal received" in stderr_text
    assert "SESSION_CLOSED" in [record["event"] for record in sandbox.audit_records()]


# -- drongo audit and legacy guidance ----------------------------------------------------


def _events(result) -> list[str]:
    """Event names in display order; also checks every record line starts ts/outcome/event."""
    lines = [
        line
        for line in result.out.splitlines()
        if not line.startswith("--") and not line.startswith("      ")  # summary / nested fields
    ]
    for line in lines:
        fields = line.split()
        assert fields[1] in {"ALLOWED", "DENIED", "INFO"}, line
        assert fields[0].endswith("Z"), line
    return [line.split()[2] for line in lines]


def _summary(result) -> str:
    return result.out.rstrip().splitlines()[-1]


def test_audit_command_tails_filters_and_redacts(sandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    secret = "ghp_auditSecretValue123"
    with AuditSink(sandbox.audit_path) as sink:
        sink.record("TOOL_CALL_ALLOWED", outcome="ALLOWED", server="mock", tool="read_file")
        sink.record(
            "POLICY_DENIED",
            outcome="DENIED",
            server="mock",
            tool="delete_file",
            code=-32003,
            env={"TOKEN": secret},
            secrets={"GITHUB_PAT": secret},
            headers={"Authorization": f"Bearer {secret}"},
        )
        sink.record("VERIFY_OK", server="mock", passes=1)
        sink.record("UNKNOWN_TOOL", outcome="DENIED", server="mock", tool="write_file", code=-32004)

    raw = sandbox.audit_path.read_text(encoding="utf-8")
    assert secret not in raw and REDACTED in raw
    assert stat.S_IMODE(sandbox.audit_path.stat().st_mode) == 0o600

    everything = sandbox.run("audit")
    denied = sandbox.run("audit", "--denied-only")
    last = sandbox.run("audit", "--tail", "1")
    last_denied = sandbox.run("audit", "--tail", "1", "--denied-only")

    assert everything.code == 0 and _events(everything) == [
        "TOOL_CALL_ALLOWED", "POLICY_DENIED", "VERIFY_OK", "UNKNOWN_TOOL",
    ]
    assert denied.code == 0 and _events(denied) == ["POLICY_DENIED", "UNKNOWN_TOOL"]
    assert "ALLOWED" not in denied.out and "VERIFY_OK" not in denied.out
    assert last.code == 0 and _events(last) == ["UNKNOWN_TOOL"]
    assert last_denied.code == 0 and _events(last_denied) == ["UNKNOWN_TOOL"]
    for result in (everything, denied, last, last_denied):
        assert secret not in result.out + result.err
        assert _summary(result) == f"-- {len(_events(result))} record(s) from {sandbox.audit_path}"
    assert _summary(everything) == f"-- 4 record(s) from {sandbox.audit_path}"
    assert REDACTED in denied.out
    assert "POLICY_DENIED" in everything.out and "tool=\"delete_file\"" in everything.out


def test_audit_command_handles_missing_malformed_and_invalid_input(sandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    missing = sandbox.run("audit")
    assert missing.code == 0 and "No audit log" in missing.out

    with AuditSink(sandbox.audit_path) as sink:
        sink.record("LOCK_DRIFT", outcome="DENIED", server="mock")
    with sandbox.audit_path.open("a", encoding="utf-8") as handle:
        handle.write("this line is not json\n\n")
    tolerated = sandbox.run("audit", "--denied-only")
    assert tolerated.code == 0 and _events(tolerated) == ["LOCK_DRIFT"]
    assert "skipped 1 malformed audit line(s)" in tolerated.err

    assert sandbox.run("audit", "--tail", "0").code == 3
    assert sandbox.run("audit", "--tail", "-3").code == 3


def test_legacy_hub_preserves_success_and_points_to_daemon(sandbox) -> None:
    result = sandbox.run("hub")
    assert result.code == 0
    assert "deprecated" in result.out and "drongo daemon" in result.out

    help_result = sandbox.run_process("--help")
    assert help_result.returncode == 0
    assert "hub" not in help_result.stdout
