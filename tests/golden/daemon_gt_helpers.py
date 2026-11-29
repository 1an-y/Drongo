"""Shared helpers for the M14 daemon Golden Tests (GT-53..GT-56)."""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any

from conftest import DrongoSandbox

from drongo.cli.daemon import SOCKET_FILENAME, TOKEN_FILENAME, DaemonServer
from drongo.config import EXIT_OK, DaemonConfig, DaemonHttpConfig


def write_daemon_block(
    sandbox: DrongoSandbox,
    *,
    http_enabled: bool = False,
    http_port: int | None = None,
    idle_ttl_ms: int | None = None,
) -> None:
    """Insert the optional `daemon:` block into the sandbox's drongo.yaml."""
    lines = ["daemon:"]
    if http_enabled:
        lines += [
            "  http:",
            "    enabled: true",
            '    bind_host: "127.0.0.1"',
        ]
        if http_port is not None:
            lines.append(f"    bind_port: {http_port}")
    if idle_ttl_ms is not None:
        lines.append(f"  idle_ttl_ms: {idle_ttl_ms}")
    block = "\n".join(lines) + "\n\n"
    text = sandbox.config_path.read_text(encoding="utf-8")
    assert "profiles:" in text
    sandbox.config_path.write_text(
        text.replace("profiles:", block + "profiles:", 1), encoding="utf-8"
    )


@contextlib.asynccontextmanager
async def running_daemon(
    sandbox: DrongoSandbox,
    *,
    idle_ttl_ms: int = 300000,
    http: DaemonHttpConfig | None = None,
    cwd: Path | None = None,
):
    """Wait for all configured listeners before yielding the daemon."""
    daemon_config = DaemonConfig(
        http=http if http is not None else DaemonHttpConfig(),
        idle_ttl_ms=idle_ttl_ms,
    )
    server = DaemonServer(
        drongo_home=sandbox.drongo_home,
        state_dir=sandbox.state_dir,
        env=sandbox.env,
        cwd=sandbox.root if cwd is None else cwd,
    )
    ready_event = asyncio.Event()

    def ready(code: int) -> None:
        assert code == EXIT_OK
        ready_event.set()

    task = asyncio.create_task(server.serve(daemon_config=daemon_config, ready=ready))
    waiter = asyncio.create_task(ready_event.wait())
    try:
        try:
            done, _ = await asyncio.wait(
                {task, waiter}, timeout=10.0, return_when=asyncio.FIRST_COMPLETED
            )
            if task in done:
                code = task.result()
                raise RuntimeError(f"drongod exited during startup with code {code}")
            if waiter not in done:
                raise TimeoutError("timed out waiting for drongod readiness")
        finally:
            waiter.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await waiter
    except BaseException:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        raise

    try:
        yield server
    finally:
        server._stop.set()
        await asyncio.wait_for(task, timeout=15.0)
        assert server.stopped_cleanly
        assert not (sandbox.state_dir / SOCKET_FILENAME).exists()


async def free_port() -> int:
    """Grab an ephemeral port, then release it (small TOCTOU risk, accepted in tests)."""
    import socket as _socket

    sock = _socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


async def http_post(
    port: int,
    target: str,
    body: dict[str, Any],
    *,
    token: str | None = None,
    host: str = "127.0.0.1",
    origin: str | None = None,
    session_id: str | None = None,
    method: str = "POST",
    accept: str = "application/json, text/event-stream",
    version: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One raw loopback HTTP request against the daemon's optional endpoint."""
    headers = {
        "Host": host,
        "Content-Type": "application/json",
        "Accept": accept,
        "Content-Length": str(len(json.dumps(body).encode())),
        "Connection": "close",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if origin is not None:
        headers["Origin"] = origin
    if session_id is not None:
        headers["Mcp-Session-Id"] = session_id
    if version is not None:
        headers["MCP-Protocol-Version"] = version
    head = (
        f"{method} {target} HTTP/1.1\r\n"
        + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        + "\r\n"
    )
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(head.encode("latin-1") + json.dumps(body).encode())
    await writer.drain()
    raw = await asyncio.wait_for(reader.read(-1), timeout=10)
    writer.close()
    head_text, _, body_bytes = raw.partition(b"\r\n\r\n")
    status = int(head_text.split(b"\r\n")[0].split()[1])
    resp_headers: dict[str, str] = {}
    for line in head_text.decode("latin-1").split("\r\n")[1:]:
        name, _, value = line.partition(":")
        resp_headers[name.strip().lower()] = value.strip()
    return status, resp_headers, body_bytes


def token_of(sandbox: DrongoSandbox) -> str | None:
    path = sandbox.state_dir / TOKEN_FILENAME
    if not path.exists():
        return None
    return path.read_text().strip()


def lock_json_of(sandbox: DrongoSandbox) -> dict[str, Any]:
    return json.loads((sandbox.drongo_home / "drongo.lock").read_text())


def assert_private(
    path: Path, *, dir_mode: int | None = None, file_mode: int | None = None
) -> None:
    import stat

    mode = stat.S_IMODE(path.stat().st_mode)
    if dir_mode is not None:
        assert mode == dir_mode, f"{path}: {oct(mode)} != {oct(dir_mode)}"
    if file_mode is not None:
        assert mode == file_mode, f"{path}: {oct(mode)} != {oct(file_mode)}"
