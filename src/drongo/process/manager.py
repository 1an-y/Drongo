"""Upstream subprocess lifecycle with start_new_session=True and two-stage process-group reaping."""

from __future__ import annotations

import asyncio
import os
import signal
import time
from collections.abc import Awaitable, Mapping, Sequence
from pathlib import Path
from typing import TypeVar

from drongo.process.env import build_clean_env

T = TypeVar("T")

SUBPROCESS_STREAM_LIMIT = 16 * 1024 * 1024 + 1024
DEFAULT_TERM_GRACE_SECONDS = 1.0


class ProcessTimeoutError(TimeoutError):
    """Raised when an upstream operation exceeds probe_timeout_ms and is reaped."""

    def __init__(self, timeout_ms: int, message: str | None = None) -> None:
        super().__init__(
            message or f"Upstream process operation timed out after {timeout_ms} ms."
        )
        self.timeout_ms = timeout_ms
        self.exit_code = 4


def _is_process_group_alive(pgid: int) -> bool:
    """Return True if any process in `pgid` is still alive."""
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _signal_process_group(pgid: int, sig: signal.Signals) -> None:
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        pass


class ManagedProcess:
    """Wrapper around an asyncio subprocess running in its own POSIX session/process group."""

    def __init__(self, proc: asyncio.subprocess.Process, pgid: int) -> None:
        self.proc = proc
        self.pid = proc.pid
        self.pgid = pgid

    @property
    def stdin(self) -> asyncio.StreamWriter | None:
        return self.proc.stdin

    @property
    def stdout(self) -> asyncio.StreamReader | None:
        return self.proc.stdout

    @property
    def stderr(self) -> asyncio.StreamReader | None:
        return self.proc.stderr

    @property
    def returncode(self) -> int | None:
        return self.proc.returncode

    async def terminate_process_group(
        self,
        *,
        grace_period_s: float = DEFAULT_TERM_GRACE_SECONDS,
    ) -> int | None:
        """Two-stage reclamation: SIGTERM -> grace_period_s -> SIGKILL on -pgid."""
        if self.proc.returncode is None or _is_process_group_alive(self.pgid):
            _signal_process_group(self.pgid, signal.SIGTERM)

            deadline = time.monotonic() + max(0.0, grace_period_s)
            if self.proc.returncode is None:
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    try:
                        await asyncio.wait_for(self.proc.wait(), timeout=remaining)
                    except TimeoutError:
                        pass

            # Wait up to remaining grace period if direct child exited but a grandchild lingers.
            while self.proc.returncode is not None and _is_process_group_alive(self.pgid):
                if time.monotonic() >= deadline:
                    break
                await asyncio.sleep(0.02)

            if self.proc.returncode is None or _is_process_group_alive(self.pgid):
                _signal_process_group(self.pgid, signal.SIGKILL)
                await self.proc.wait()
                kill_deadline = time.monotonic() + 0.5
                while _is_process_group_alive(self.pgid) and time.monotonic() < kill_deadline:
                    await asyncio.sleep(0.01)

        return self.proc.returncode


async def spawn_stdio_process(
    command: str,
    args: Sequence[str] = (),
    *,
    env_allowlist: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
    secrets: Mapping[str, str] | None = None,
    host_env: Mapping[str, str] | None = None,
    cwd: str | Path | None = None,
    stream_limit: int = SUBPROCESS_STREAM_LIMIT,
) -> ManagedProcess:
    """Spawn an upstream stdio MCP server with scrubbed env and start_new_session=True."""
    clean_env = build_clean_env(
        env_allowlist=env_allowlist,
        env=env,
        secrets=secrets,
        host_env=host_env,
    )
    proc = await asyncio.create_subprocess_exec(
        command,
        *args,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=clean_env,
        cwd=str(cwd) if cwd is not None else None,
        start_new_session=True,
        limit=stream_limit,
    )
    try:
        pgid = os.getpgid(proc.pid)
    except ProcessLookupError:
        pgid = proc.pid
    return ManagedProcess(proc=proc, pgid=pgid)


async def run_with_watchdog(
    managed: ManagedProcess,
    coro: Awaitable[T],
    *,
    timeout_ms: int,
    grace_period_s: float = DEFAULT_TERM_GRACE_SECONDS,
) -> T:
    """Run an upstream coroutine with a hard timeout that reclaims the entire process group."""
    try:
        return await asyncio.wait_for(coro, timeout=timeout_ms / 1000.0)
    except TimeoutError as exc:
        await managed.terminate_process_group(grace_period_s=grace_period_s)
        raise ProcessTimeoutError(timeout_ms) from exc
