"""Upstream subprocess lifecycle with start_new_session=True and two-stage process-group reaping."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import signal
import socket
import sys
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from urllib.parse import quote, quote_plus

from drongo.config import (
    ConfigError,
    ServerConfig,
    build_placeholder_context,
    resolve_drongo_home,
)
from drongo.process.env import build_clean_env, build_server_env
from drongo.process.linux_limits import BOOTSTRAP, PidCgroup, check_rlimits
from drongo.sandbox import EgressGateway, PROXY_URL, prepare_sandbox, receive_listener

SUBPROCESS_STREAM_LIMIT = 16 * 1024 * 1024 + 1024
DEFAULT_TERM_GRACE_SECONDS = 1.0
_GROUP_EXIT_GRACE_SECONDS = 0.5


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


async def _wait_for_group_exit(pgid: int, timeout_s: float) -> bool:
    deadline = time.monotonic() + max(0.0, timeout_s)
    while _is_process_group_alive(pgid):
        if time.monotonic() >= deadline:
            return False
        await asyncio.sleep(0.01)
    return True


async def _signal_process_group(pgid: int, sig: signal.Signals) -> None:
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        pass
    except PermissionError as exc:
        # Darwin can return EPERM while an exiting group has no signalable
        # members. Only ESRCH from the group probe confirms it has gone.
        if not await _wait_for_group_exit(pgid, _GROUP_EXIT_GRACE_SECONDS):
            raise PermissionError(
                exc.errno, f"cannot send {sig.name} to upstream process group {pgid}: {exc.strerror}"
            ) from exc


class ManagedProcess:
    """Wrapper around an asyncio subprocess running in its own POSIX session/process group."""

    def __init__(self, proc: asyncio.subprocess.Process, pgid: int) -> None:
        self.proc = proc
        self.pid = proc.pid
        self.pgid = pgid
        self._owner_fd: int | None = None
        self._termination: asyncio.Task[int | None] | None = None
        self._cgroup: PidCgroup | None = None
        self._gateway: EgressGateway | None = None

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
        if self._termination is None:
            self._termination = asyncio.create_task(self._terminate(grace_period_s))
        try:
            return await asyncio.shield(self._termination)
        except asyncio.CancelledError:
            await self._termination
            raise

    def _close_owner_pipe(self) -> None:
        if self._owner_fd is not None:
            os.close(self._owner_fd)
            self._owner_fd = None

    async def _terminate(self, grace_period_s: float) -> int | None:
        """Two-stage reclamation of the upstream's process group."""
        if self.pgid <= 1 or self.pgid == os.getpgrp():
            raise ValueError(f"Unsafe process group for upstream termination: {self.pgid}")
        if self._gateway is not None:
            await self._gateway.close()
        if self._owner_fd is not None:
            # The Seatbelt owner has a separate group and reaps the sandbox wrapper.
            self._close_owner_pipe()
        elif _is_process_group_alive(self.pgid):
            await _signal_process_group(self.pgid, signal.SIGTERM)
            if not await _wait_for_group_exit(self.pgid, grace_period_s):
                await _signal_process_group(self.pgid, signal.SIGKILL)
        if self._cgroup is not None:
            self._cgroup.kill()

        # Process.wait can also wait for paused stdout/stderr pipes to disconnect.
        # Once the child watcher has reaped the process, close those pipes explicitly.
        while self.proc.returncode is None:
            await asyncio.sleep(0.01)
        self.proc._transport.close()
        await _wait_for_group_exit(self.pgid, _GROUP_EXIT_GRACE_SECONDS)
        if self._cgroup is not None:
            await self._cgroup.close()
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
    return await _spawn((command, *args), clean_env, cwd, stream_limit)


async def _seatbelt_stderr_tail(
    stream: asyncio.StreamReader, env: Mapping[str, str],
) -> str:
    limit = 8192
    tail = bytearray()
    truncated = False
    while chunk := await stream.read(4096):
        tail.extend(chunk)
        if len(tail) > limit:
            del tail[:-limit]
            truncated = True
    if truncated:
        # Ignore the partial first line, which might start inside a private value.
        _, newline, tail = tail.partition(b"\n")
        if not newline:
            return "[oversized stderr line omitted]"
    text = tail.decode(errors="replace").strip()
    values: set[str] = set()
    for value in env.values():
        if not value:
            continue
        encoded = os.fsencode(value)
        values.update((value, quote(value, errors="surrogatepass"), quote_plus(value, errors="surrogatepass"),
                       json.dumps(value, ensure_ascii=True)[1:-1], repr(value)[1:-1]))
        values.update(variant.decode().rstrip("=") for variant in
                      (base64.b64encode(encoded), base64.urlsafe_b64encode(encoded)))
        values.update(value.splitlines())
    values.discard("")
    if values:
        pattern = "|".join(re.escape(value) for value in sorted(values, key=len, reverse=True))
        text = re.sub(pattern, "[REDACTED]", text)
    return "\n".join(text.splitlines()[-8:])[-2048:]


async def spawn_server_stdio(
    server: ServerConfig,
    *,
    host_env: Mapping[str, str] | None,
    cwd: Path | None,
    secrets: Mapping[str, str],
    egress_denied: Callable[[], None] | None = None,
) -> ManagedProcess:
    """Apply the server's stdio launch contract before creating a subprocess."""
    context = build_placeholder_context(cwd=cwd, env=host_env)
    command, args = server.expand_command(context), server.expand_args(context)
    launch_env = build_server_env(server, context, host_env=host_env, secrets=secrets)
    policy = server.sandbox
    if policy is None or not policy.enabled:
        return await _spawn((command, *args), launch_env, cwd, SUBPROCESS_STREAM_LIMIT)

    if policy.seccomp is None and policy.egress_allowlist is None:
        return await _spawn_sandboxed(server, command, args, context, launch_env, cwd, host_env)
    if policy.egress_allowlist is not None:
        for name in tuple(launch_env):
            if name.lower().endswith('_proxy'):
                del launch_env[name]
        for name in ('https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY'):
            launch_env[name] = PROXY_URL
    receiver, sender = socket.socketpair()
    with receiver, sender:
        receiver.setblocking(False)
        child = await _spawn_sandboxed(server, command, args, context, launch_env, cwd, host_env,
                                       ready_fd=sender.fileno())
        sender.close()
        try:
            async with asyncio.timeout(5):
                if policy.egress_allowlist is not None:
                    child._gateway = EgressGateway(policy.egress_allowlist.permits, egress_denied)
                    await child._gateway.start(await receive_listener(receiver))
                elif await asyncio.get_running_loop().sock_recv(receiver, 1) != b"1":
                    raise ConfigError("Linux sandbox failed before Seccomp readiness.")
        except BaseException as exc:
            await child.terminate_process_group()
            if isinstance(exc, (OSError, TimeoutError)):
                raise ConfigError("Linux sandbox failed before Seccomp or egress readiness.") from exc
            raise
        return child


async def _spawn_sandboxed(server, command, args, context, launch_env, cwd, host_env,
                           *, ready_fd: int | None = None) -> ManagedProcess:
    policy = server.sandbox
    assert policy is not None
    async with prepare_sandbox(
        policy,
        command,
        args,
        context=context,
        launch_env=launch_env,
        cwd=cwd,
        drongo_home=resolve_drongo_home(host_env),
        workspace_bound=server.isolation not in {"per-profile", "shared"},
        ready_fd=ready_fd,
    ) as launch:
        if launch.ready:
            try:
                child = await _spawn_seatbelt(launch.argv, launch_env, launch.cwd)
            except OSError as exc:
                raise ConfigError("Cannot start Seatbelt process owner.") from exc
            try:
                assert child.stdout is not None
                async with asyncio.timeout(5):
                    marker = await child.stdout.readexactly(len(launch.ready))
                if marker != launch.ready:
                    raise ConfigError("Seatbelt bootstrap returned an invalid readiness marker.")
            except (TimeoutError, asyncio.IncompleteReadError, ConfigError) as exc:
                assert child.stderr is not None
                stderr = asyncio.create_task(_seatbelt_stderr_tail(child.stderr, launch_env))
                try:
                    await child.terminate_process_group()
                    try:
                        detail = await asyncio.wait_for(stderr, timeout=1)
                    except (OSError, TimeoutError):
                        detail = "stderr unavailable"
                finally:
                    stderr.cancel()
                    await asyncio.gather(stderr, return_exceptions=True)
                reason = (
                    str(exc) if isinstance(exc, ConfigError)
                    else "Seatbelt rejected the profile or failed before bootstrap readiness."
                )
                raise ConfigError(
                    f"{reason} (exit {child.returncode}, stderr tail: {detail!a})"
                ) from exc
            except BaseException:
                await child.terminate_process_group()
                raise
            return child
        if policy.resources:
            return await _spawn_limited(launch.argv, launch_env, launch.cwd,
                                        launch.descriptors, policy.resources)
        return await _spawn(
            launch.argv, launch_env, launch.cwd,
            SUBPROCESS_STREAM_LIMIT, launch.descriptors,
        )


async def _spawn_limited(argv, env, cwd, descriptors, resources) -> ManagedProcess:
    limits = check_rlimits(resources)
    group = PidCgroup(resources['max_pids']) if 'max_pids' in resources else None
    child = None
    write_fd = None
    try:
        read_fd, write_fd = os.pipe()
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        with os.fdopen(read_fd, 'rb') as pipe:
            transport, _ = await asyncio.get_running_loop().connect_read_pipe(lambda: protocol, pipe)
            try:
                membership = str(group.path / 'cgroup.procs') if group is not None else ''
                child = await _spawn(
                    (sys.executable, '-I', '-S', '-c', BOOTSTRAP, str(write_fd),
                     membership, json.dumps(limits), *argv), env, cwd,
                    SUBPROCESS_STREAM_LIMIT, (*descriptors, write_fd),
                )
                child._cgroup = group
                os.close(write_fd)
                write_fd = None
                async with asyncio.timeout(5):
                    if await reader.read(1) != b'1':
                        raise ConfigError('Cannot install sandbox resource limits.')
            finally:
                transport.close()
        return child
    except BaseException as exc:
        if child is not None:
            await child.terminate_process_group()
        elif group is not None:
            group.kill()
            await group.close()
        if isinstance(exc, (OSError, TimeoutError)):
            raise ConfigError('Cannot start the Linux sandbox resource launcher.') from exc
        raise
    finally:
        if write_fd is not None:
            os.close(write_fd)


async def _spawn_seatbelt(
    argv: Sequence[str], env: Mapping[str, str], cwd: Path | None,
) -> ManagedProcess:
    # The writer is private to Drongo. EOF survives SIGKILL and is never inherited upstream.
    read_fd, write_fd = os.pipe()
    try:
        owner = Path(__file__).with_name("seatbelt_owner.py")
        child = await _spawn(
            (sys.executable, "-I", "-S", str(owner), str(read_fd), *argv),
            env, cwd, SUBPROCESS_STREAM_LIMIT, (read_fd,),
        )
    except BaseException:
        os.close(write_fd)
        raise
    finally:
        os.close(read_fd)
    child._owner_fd = write_fd

    # Release our pipe even when the upstream exits on its own.
    async def watch() -> None:
        try:
            await child.proc.wait()
        finally:
            child._close_owner_pipe()

    asyncio.create_task(watch())
    return child


async def _spawn(
    argv: Sequence[str],
    env: Mapping[str, str],
    cwd: str | Path | None,
    stream_limit: int,
    pass_fds: tuple[int, ...] = (),
) -> ManagedProcess:
    async def start() -> asyncio.subprocess.Process:
        return await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            cwd=str(cwd) if cwd is not None else None,
            start_new_session=True,
            limit=stream_limit,
            pass_fds=pass_fds,
        )
    task = asyncio.create_task(start())
    try:
        proc = await asyncio.shield(task)
    except asyncio.CancelledError:
        [result] = await asyncio.gather(task, return_exceptions=True)
        if isinstance(result, asyncio.subprocess.Process):
            await ManagedProcess(result, result.pid).terminate_process_group()
        raise
    return ManagedProcess(proc, proc.pid)


async def run_with_watchdog[T](
    managed: ManagedProcess,
    coro: Awaitable[T],
    *,
    timeout_ms: int,
    grace_period_s: float = DEFAULT_TERM_GRACE_SECONDS,
) -> T:
    """Run an upstream coroutine with a hard timeout that reclaims the entire process group."""
    try:
        return await asyncio.wait_for(coro, timeout=timeout_ms / 1000.0)
    except asyncio.CancelledError:
        await managed.terminate_process_group(grace_period_s=grace_period_s)
        raise
    except TimeoutError as exc:
        await managed.terminate_process_group(grace_period_s=grace_period_s)
        raise ProcessTimeoutError(timeout_ms) from exc
