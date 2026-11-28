"""`drongo daemon`: the drongod local daemon (SPEC-v0.3 §3) and its CLI.

Exit codes: start/stop/status/reload all return `0` success (status: running),
`1` when the daemon is not running (stop/status/reload), `3` configuration or
endpoint-state errors, `5` when `state.db` is unusable.

Boundary red lines implemented here and not configurable anywhere:
- the UDS at ${DRONGO_STATE_DIR}/drongod.sock is 0600; every accepted connection is
  checked for same-UID via SO_PEERCRED/getpeereid BEFORE its first byte is read, and
  a foreign-UID peer is closed on sight; a stale socket file refuses startup;
- the optional loopback HTTP endpoint is OFF by default; when enabled it accepts
  Bearer-token auth only (256-bit token, drongod.token 0600, rotated every start),
  loopback Host, and null/same-origin Origin — everything else gets 401/403;
- shutdown (SIGTERM/SIGINT or `daemon stop`) reclaims every pooled upstream process
  group, removes socket/token/pid files, and leaves zero orphans.

The daemon is a frame relay and pool manager, not a governance plane: every attached
session keeps its own wrap-side RuntimeSession (policy, approvals, UNKNOWN ledger,
audit, egress redaction); the daemon only multiplexes one pooled upstream across
attachments with per-attachment ID translation and fans pool-level drift out.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import os
import re
import secrets as _secrets
import signal
import socket
import sys
from collections.abc import Mapping
from functools import partial
from pathlib import Path
from typing import Any, TextIO

from drongo import __version__
from drongo.cli.probe import build_remote_endpoint
from drongo.cli.servers import compute_server_status
from drongo.cli.wrap import offline_drift_details
from drongo.config import (
    EXIT_CONFIG_ERROR,
    EXIT_CONFLICT,
    EXIT_OK,
    ConfigError,
    DaemonConfig,
    DrongoConfig,
    ServerConfig,
    build_placeholder_context,
    load_config,
)
from drongo.integrity import (
    IntegrityError,
    compute_l1_launch_hash,
    fingerprint_secrets,
    host_platform_key,
    load_lock_if_present,
)
from drongo.process import spawn_stdio_process
from drongo.protocol import (
    MAX_FRAME_BYTES,
    DrongoErrorCode,
    FrameTooLargeError,
    InvalidJsonRpcError,
    MessageKind,
    RequestRegistry,
    is_supported_protocol_version,
    make_error_response,
    method_not_allowed_error,
    parse_jsonrpc_bytes,
    serialize_jsonrpc,
)
from drongo.runtime.pool import (
    InstancePool,
    PoolDriftLockedError,
    PoolEntry,
    PoolIdentity,
    PoolLease,
)
from drongo.storage import AuditSink, SQLiteWALStateStore, StateStoreError
from drongo.transport import (
    RemoteTransportError,
    RemoteUpstream,
    StdioFrameReader,
    StdioFrameWriter,
    write_diagnostic,
)
from drongo.transport.daemon_link import (
    PID_FILENAME,
    SOCKET_FILENAME,
    TOKEN_FILENAME,
    UDS_STREAM_LIMIT,
    DaemonFrameReader,
    encode_control,
    open_daemon_connection,
    peer_uid,
    split_frame,
)

_REAP_INTERVAL_S = 0.5
_REASONS = {
    200: "OK",
    204: "No Content",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
}


# ---------------------------------------------------------------------------
# lifecycle-file helpers


def _remove_quiet(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def generate_token() -> str:
    """256 bits of randomness; drongod.token is 0600 and rotated on every start."""
    return _secrets.token_hex(32)


# ---------------------------------------------------------------------------
# pooled-instance handle adapter


class _StdioHandle:
    """Pooled stdio processes expose the same frame surface as RemoteUpstream."""

    def __init__(self, reader: StdioFrameReader, writer: StdioFrameWriter) -> None:
        self.frame_reader = reader
        self.frame_writer = writer


# ---------------------------------------------------------------------------
# attachments


class _Attachment:
    """One attached session: ID translation between the wrap-side frame space and the
    shared upstream, plus the sink its responses return to."""

    def __init__(
        self, pump: _InstancePump, lease: PoolLease, writer: asyncio.StreamWriter
    ) -> None:
        self.pump = pump
        self.lease = lease
        self.writer = writer
        self.registry = RequestRegistry(allocate_upstream_id=partial(next, pump.ids))
        self.epoch = 0

    def write(self, data: bytes) -> None:
        if self.writer.transport.get_write_buffer_size() > MAX_FRAME_BYTES:
            self.writer.transport.abort()
        elif not self.writer.is_closing():
            self.writer.write(data)

    def response(self, payload: dict[str, Any]) -> None:
        self.write(serialize_jsonrpc(payload))

    async def forward(self, message) -> None:
        pump = self.pump
        if message.kind is MessageKind.REQUEST:
            cached_initialize = (
                message.method == "initialize" and pump.init_response is not None
            )
            if (self.lease.entry.drift_locked and not cached_initialize) or (
                message.method == "tools/call" and self.epoch != pump.epoch
            ):
                self.response(
                    make_error_response(
                        message.id,
                        int(DrongoErrorCode.LOCK_DRIFT),
                        "Pooled upstream is being verified or drift-locked",
                    )
                )
                return
            if message.method == "initialize":
                await pump.initialize(self, message)
                return
            outbound, entry = self.registry.translate_client_request(message)
            pump.pending[entry.upstream_id] = self
            self.lease.begin_call()
        elif message.kind is MessageKind.RESPONSE or self.lease.entry.drift_locked:
            return
        elif message.method == "notifications/cancelled":
            outbound = self.registry.translate_cancelled_notification(message)
            if outbound is None:
                return
        elif message.method == "notifications/initialized" and pump.initialized:
            return
        else:
            outbound = message.raw
        if message.method == "notifications/initialized":
            pump.initialized = True
        try:
            await pump.entry.handle.frame_writer.write_message(outbound)
        except (ConnectionError, RemoteTransportError):
            pump.task.cancel()
            raise


class _InstancePump:
    """Own the sole upstream MCP handshake, request ID space and reader."""

    def __init__(self, daemon: DaemonServer, entry: PoolEntry) -> None:
        self.daemon = daemon
        self.entry = entry
        self.ids = itertools.count(1)
        self.pending: dict[int, _Attachment] = {}
        self.attachments: set[_Attachment] = set()
        self.init_response: dict[str, Any] | None = None
        self.init_waiters: dict[_Attachment, Any] = {}
        self.init_id: int | None = None
        self.initialized = False
        self.epoch = 0
        self.task = daemon._schedule(self.run())

    async def initialize(self, attachment: _Attachment, message) -> None:
        if self.init_response is not None:
            attachment.response({**self.init_response, "id": message.id})
            return
        self.init_waiters[attachment] = message.id
        if self.init_id is None:
            self.init_id = next(self.ids)
            attachment.lease.begin_call()
            try:
                await self.entry.handle.frame_writer.write_message(
                    {**message.raw, "id": self.init_id}
                )
            except (ConnectionError, RemoteTransportError):
                self.task.cancel()
                raise

    def broadcast_control(self, payload: dict[str, Any]) -> None:
        data = encode_control(payload)
        for attachment in self.attachments:
            attachment.write(data)

    async def run(self) -> None:
        reader = self.entry.handle.frame_reader
        writer = self.entry.handle.frame_writer
        try:
            while True:
                try:
                    message = await reader.read_message()
                except InvalidJsonRpcError:
                    continue
                except FrameTooLargeError as exc:
                    if exc.is_notification:
                        continue
                    break
                if message is None:
                    break
                if message.kind is MessageKind.RESPONSE:
                    if type(message.id) is not int:
                        continue
                    if message.id == self.init_id and self.init_response is None:
                        self.entry.in_flight -= 1
                        self.init_response = message.raw
                        for attachment, request_id in self.init_waiters.items():
                            attachment.response({**message.raw, "id": request_id})
                        self.init_waiters.clear()
                        self.daemon.pool.start_idle(self.entry)
                        continue
                    attachment = self.pending.pop(message.id, None)
                    if attachment is not None:
                        attachment.lease.end_call()
                        _, request = attachment.registry.resolve_upstream_response(
                            message
                        )
                        if attachment in self.attachments and request is not None:
                            attachment.response(
                                attachment.registry.restore_client_response(
                                    message, request
                                )
                            )
                elif message.kind is MessageKind.REQUEST:
                    await writer.write_message(
                        method_not_allowed_error(message.id, message.method)
                    )
                elif message.method == "notifications/tools/list_changed":
                    self.epoch += 1
                    self.broadcast_control({"op": "list_changed", "epoch": self.epoch})
                # Other notifications have no reliably isolated recipient in a shared session.
                elif self.entry.identity.isolation == "per-session":
                    for attachment in self.attachments:
                        attachment.response(message.raw)
        finally:
            for attachment in self.attachments:
                attachment.writer.close()
            if self.daemon.pumps.get(self.entry.pool_key) is self:
                del self.daemon.pumps[self.entry.pool_key]
            self.daemon.pool.discard(self.entry)


# ---------------------------------------------------------------------------
# the daemon itself


class DaemonServer:
    def __init__(
        self,
        *,
        drongo_home: Path,
        state_dir: Path,
        env: Mapping[str, str] | None,
        cwd: Path | None,
        stderr: TextIO | None = None,
    ) -> None:
        self.drongo_home = drongo_home
        self.state_dir = state_dir
        self.env = env
        self.cwd = cwd
        self._stderr = stderr
        self.pool = InstancePool()
        self.config: DrongoConfig | None = None
        self._audit: AuditSink | None = None
        self.pumps: dict[str, _InstancePump] = {}
        self.http_sessions: dict[str, str] = {}
        self._connections: set[asyncio.StreamWriter] = set()
        self._handlers: set[asyncio.Task] = set()
        self._owned_paths: list[Path] = []
        self._stop_waiters: set[asyncio.StreamWriter] = set()
        self._stop = asyncio.Event()
        self._uds_server: asyncio.base_events.Server | None = None
        self._http_server: asyncio.base_events.Server | None = None
        self._token: str | None = None
        self._background: list[asyncio.Task[None]] = []
        self.stopped_cleanly = False

    # -- plumbing ----------------------------------------------------------------

    def _log(self, message: str) -> None:
        write_diagnostic(f"drongod: {message}", stderr=self._stderr)

    def _schedule(self, coro) -> asyncio.Task[None]:
        task = asyncio.get_running_loop().create_task(coro)
        self._background.append(task)
        task.add_done_callback(self._reap_task)
        return task

    def _reap_task(self, task: asyncio.Task[None]) -> None:
        try:
            self._background.remove(task)
        except ValueError:
            pass
        if not task.cancelled() and task.exception() is not None:
            self._log("background task failed")

    def socket_path(self) -> Path:
        return self.state_dir / SOCKET_FILENAME

    # -- startup -------------------------------------------------------------------

    async def serve(
        self, *, daemon_config: DaemonConfig, ready=None, detached: bool = False
    ) -> int:
        self.config = load_config(
            self.drongo_home / "drongo.yaml", cwd=self.cwd, env=self.env
        )
        self._check_store()
        self._audit = AuditSink(self.config.defaults.audit_log)

        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        loop = asyncio.get_running_loop()
        signals = (signal.SIGTERM, signal.SIGINT)
        for signum in signals:
            loop.add_signal_handler(signum, self._stop.set)
        try:
            if detached:
                self._write_lifecycle_file(PID_FILENAME, f"{os.getpid()}\n")
            path = self.socket_path()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                old_umask = os.umask(0o077)
                try:
                    sock.bind(str(path))
                except OSError as exc:
                    raise ConfigError(
                        f"Cannot bind '{path}'; remove a stale socket manually."
                    ) from exc
                finally:
                    os.umask(old_umask)
                self._owned_paths.append(path)
                path.chmod(0o600)
                self._uds_server = await asyncio.start_unix_server(
                    self._accept_uds, sock=sock.dup(), limit=UDS_STREAM_LIMIT
                )
            http = daemon_config.http
            if http.enabled:
                self._token = generate_token()
                self._write_lifecycle_file(TOKEN_FILENAME, self._token + "\n")
                self._http_server = await asyncio.start_server(
                    self._accept_http, "127.0.0.1", http.bind_port
                )
            self._audit.record("DAEMON_START")
            if ready is not None:
                ready(EXIT_OK)
            self._log(f"listening on {path}")
            self._schedule(self._reap_loop(daemon_config.idle_ttl_ms))
            await self._stop.wait()
        finally:
            try:
                await self._shutdown()
            finally:
                self._audit.close()
                for signum in signals:
                    loop.remove_signal_handler(signum)
        self.stopped_cleanly = True
        return EXIT_OK

    def _write_lifecycle_file(self, name: str, value: str) -> None:
        path = self.state_dir / name
        previous_umask = os.umask(0o077)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        finally:
            os.umask(previous_umask)
        self._owned_paths.append(path)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(value)

    async def _reap_loop(self, idle_ttl_ms: float) -> None:
        while True:
            await asyncio.sleep(_REAP_INTERVAL_S)
            self.pool.reap_idle(idle_ttl_ms)

    async def _shutdown(self) -> None:
        for server in (self._uds_server, self._http_server):
            if server is not None:
                server.close()
        for writer in self._connections - self._stop_waiters:
            writer.transport.abort()
        for task in self._handlers:
            task.cancel()
        await asyncio.gather(*self._handlers, return_exceptions=True)
        code = EXIT_OK
        try:
            await self.pool.close()
            if self._uds_server is not None:
                self._audit.record("DAEMON_STOP")
        except OSError:
            code = EXIT_CONFIG_ERROR
            raise
        finally:
            for task in list(self._background):
                task.cancel()
            await asyncio.gather(*self._background, return_exceptions=True)
            for path in reversed(self._owned_paths):
                _remove_quiet(path)
            for writer in self._stop_waiters:
                writer.write(encode_control({"op": "stop_ok", "code": code}))
                writer.close()
            for server in (self._uds_server, self._http_server):
                if server is not None:
                    await server.wait_closed()

    def _accept_uds(self, reader, writer) -> None:
        if peer_uid(writer.get_extra_info("socket")) != os.getuid():
            writer.close()
            return
        self._accept(self._handle_uds_connection, reader, writer)

    def _accept_http(self, reader, writer) -> None:
        self._accept(self._handle_http_connection, reader, writer)

    def _accept(self, handler, reader, writer) -> None:
        if self._stop.is_set():
            writer.close()
            return
        self._connections.add(writer)

        async def run() -> None:
            try:
                await handler(reader, writer)
            except (
                ConnectionError,
                ValueError,
                TimeoutError,
                InvalidJsonRpcError,
                FrameTooLargeError,
            ):
                pass
            finally:
                self._connections.discard(writer)
                if writer not in self._stop_waiters:
                    writer.close()

        task = self._schedule(run())
        self._handlers.add(task)
        task.add_done_callback(self._handlers.discard)

    async def _handle_uds_connection(self, reader, writer) -> None:
        first = await asyncio.wait_for(reader.readline(), timeout=10.0)
        if not first:
            return
        control, _ = split_frame(first.strip())
        if control is None:
            return
        operation = control.get("op")
        if operation == "attach":
            await self._handle_attach(control, reader, writer)
            return
        if operation == "stop":
            self._stop_waiters.add(writer)
            self._stop.set()
            return
        if operation == "status":
            try:
                self._check_store()
            except StateStoreError:
                writer.write(
                    encode_control({"op": "status_err", "code": EXIT_CONFLICT})
                )
                await writer.drain()
                return
            http_port = (
                self._http_server.sockets[0].getsockname()[1]
                if self._http_server is not None
                else None
            )
            reply = {
                "op": "status_ok",
                "pool": self.pool.snapshot(),
                "uds": str(self.socket_path()),
                "http": f"http://127.0.0.1:{http_port}" if http_port else None,
            }
        elif operation == "reload":
            reply = self._reload()
        else:
            return
        writer.write(encode_control(reply))
        await writer.drain()

    def _check_store(self) -> None:
        store = SQLiteWALStateStore(self.state_dir)
        try:
            store.sweep()
        finally:
            store.close()

    def _reload(self) -> dict[str, Any]:
        try:
            config = load_config(
                self.drongo_home / "drongo.yaml", cwd=self.cwd, env=self.env
            )
            self._check_store()
            for entry in self.pool.entries():
                server = config.servers.get(entry.identity.server_name)
                if server is None or (
                    server.isolation != entry.identity.isolation
                    or compute_l1_launch_hash(server) != entry.identity.l1_launch_hash
                ):
                    self._fan_out_drift(entry)
                    continue
                try:
                    self._check_launch(server, self._launch_cwd(entry.identity))
                except (ConfigError, IntegrityError):
                    self._fan_out_drift(entry)
            audit = AuditSink(config.defaults.audit_log)
            try:
                audit.record("DAEMON_RELOAD")
            except OSError:
                audit.close()
                raise
            self._audit.close()
            self._audit = audit
            self.config = config
        except StateStoreError:
            return {"op": "reload_err", "code": EXIT_CONFLICT}
        except (ConfigError, OSError):
            return {"op": "reload_err", "code": EXIT_CONFIG_ERROR}
        return {"op": "reload_ok", "servers": sorted(config.servers)}

    def _launch_cwd(self, identity: PoolIdentity) -> Path | None:
        if identity.isolation in {"per-session", "per-workspace"}:
            return Path(identity.workspace_path)
        return self.cwd

    def _check_launch(self, server: ServerConfig, cwd: Path | None) -> None:
        lock = load_lock_if_present(self.drongo_home / "drongo.lock")
        locked = lock.servers.get(server.name) if lock else None
        status = compute_server_status(server, env=self.env, cwd=cwd)
        if locked is None or offline_drift_details(
            status=status,
            locked=locked,
            state_dir=self.state_dir,
            host_platform=host_platform_key(),
        ):
            raise ConfigError("Daemon launch configuration does not match the lock.")

    async def _handle_attach(self, control, reader, writer) -> None:
        name = control.get("server")
        try:
            server = self.config.servers[name]
            launch_hash = compute_l1_launch_hash(server)
            if control.get("l1_launch_hash") != launch_hash:
                raise ConfigError(
                    "Daemon configuration differs from wrap; reload required."
                )
            values = control.get("secrets")
            if (
                not isinstance(values, dict)
                or values.keys() != server.secrets.keys()
                or any(not isinstance(value, str) for value in values.values())
            ):
                raise ConfigError("Invalid secret references in daemon attachment.")
            workspace = control.get("workspace_path")
            if not isinstance(workspace, str) or not os.path.isabs(workspace):
                raise ConfigError("Invalid workspace in daemon attachment.")
            identity = PoolIdentity(
                name,
                launch_hash,
                fingerprint_secrets(values),
                server.isolation,
                control.get("session_id"),
                os.path.realpath(workspace),
                control.get("profile_name"),
            )
            cwd = self._launch_cwd(identity)
            self._check_launch(server, cwd)

            async def factory(_key: str):
                return await self._spawn_instance(server, values, cwd)

            lease, _ = await self.pool.attach(identity, factory)
        except (
            ConfigError,
            KeyError,
            TypeError,
            ValueError,
            OSError,
            TimeoutError,
            RemoteTransportError,
            PoolDriftLockedError,
            IntegrityError,
        ):
            writer.write(
                encode_control(
                    {
                        "op": "attach_err",
                        "detail": "Daemon refused the upstream attachment.",
                    }
                )
            )
            await writer.drain()
            return

        entry = lease.entry
        if self.config.servers.get(name) != server:
            lease.release()
            self._fan_out_drift(entry)
            return
        pump = self.pumps.get(entry.pool_key)
        if pump is None or pump.entry is not entry:
            pump = _InstancePump(self, entry)
            self.pumps[entry.pool_key] = pump
        attachment = _Attachment(pump, lease, writer)
        attachment.epoch = pump.epoch
        pump.attachments.add(attachment)

        def on_control(payload):
            if payload.get("op") == "session_drift":
                self._fan_out_drift(entry)
            if (
                payload.get("op") == "list_changed_ack"
                and payload.get("epoch") == pump.epoch
            ):
                attachment.epoch = pump.epoch

        try:
            writer.write(
                encode_control({"op": "attach_ok", "pool_key": entry.pool_key})
            )
            await writer.drain()
            link_reader = DaemonFrameReader(reader, on_control=on_control)
            while (message := await link_reader.read_message()) is not None:
                await attachment.forward(message)
        finally:
            pump.attachments.discard(attachment)
            pump.init_waiters.pop(attachment, None)
            lease.release()

    async def _spawn_instance(self, server: ServerConfig, values, cwd: Path | None):
        if server.is_remote:
            endpoint = build_remote_endpoint(
                server, env=self.env, cwd=cwd, resolved_secrets=values
            )
            upstream = RemoteUpstream(endpoint, stderr=self._stderr)
            try:
                await asyncio.wait_for(upstream.connect(), timeout=10)
            except BaseException:
                await upstream.aclose()
                raise
            return upstream, upstream.aclose

        context = build_placeholder_context(cwd=cwd, env=self.env)
        managed = await spawn_stdio_process(
            server.expand_command(context),
            server.expand_args(context),
            env_allowlist=server.env_allowlist,
            env=server.expand_env(context),
            secrets=values,
            host_env=self.env,
            cwd=cwd,
        )

        async def consume_stderr() -> None:
            while await managed.stderr.read(65536):
                pass

        stderr_task = asyncio.create_task(consume_stderr())

        async def close() -> None:
            try:
                await managed.terminate_process_group()
            finally:
                stderr_task.cancel()
                await asyncio.gather(stderr_task, return_exceptions=True)

        return _StdioHandle(
            StdioFrameReader(managed.stdout), StdioFrameWriter(managed.stdin)
        ), close

    def _fan_out_drift(self, entry: PoolEntry) -> None:
        pump = self.pumps.get(entry.pool_key)
        if entry.drift_locked or (pump is not None and pump.entry is not entry):
            return
        self.pool.mark_drift(entry)
        if pump is not None:
            pump.broadcast_control({"op": "pool_drift"})

    # -- loopback HTTP downstream (boundary surface; protocol completion lands M15) -----

    async def _handle_http_connection(self, reader, writer) -> None:
        async with asyncio.timeout(10):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                method, target, headers = _parse_http_head(head)
                status = self._http_boundary_status(headers)
                if status is None:
                    length = headers.get("content-length", "0")
                    if (
                        not re.fullmatch(r"[0-9]{1,8}", length)
                        or int(length) > MAX_FRAME_BYTES
                        or "transfer-encoding" in headers
                    ):
                        raise ValueError("invalid HTTP body framing")
                    body = await reader.readexactly(int(length))
                    status, extra, body = self._handle_http_request(
                        method, target, headers, body
                    )
                else:
                    extra, body = {}, b""
            except (
                ValueError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                InvalidJsonRpcError,
            ):
                status, extra, body = 400, {}, b""
            writer.write(_http_head(status, extra, len(body)) + body)
            await writer.drain()

    def _http_boundary_status(self, headers: dict[str, str]) -> int | None:
        expected = f"Bearer {self._token}".encode("ascii")
        if self._token is None or not _secrets.compare_digest(
            headers.get("authorization", "").encode("latin-1"), expected
        ):
            return 401
        match = re.fullmatch(
            r"(localhost|127\.0\.0\.1)(?::([0-9]{1,5}))?",
            headers.get("host", "").lower(),
        )
        if match is None:
            return 403
        host, raw_port = match.groups()
        if raw_port is not None and not (1 <= int(raw_port) <= 65535):
            return 403
        authority = (
            host
            if raw_port is None or int(raw_port) == 80
            else f"{host}:{int(raw_port)}"
        )
        origin = headers.get("origin")
        if (
            origin is not None
            and origin != "null"
            and origin.lower() != f"http://{authority}"
        ):
            return 403
        return None

    def _handle_http_request(self, method, target, headers, body):
        prefix = "/mcp/"
        server = target.removeprefix(prefix)
        if not target.startswith(prefix) or server not in self.config.servers:
            return 404, {}, b""
        session_id = headers.get("mcp-session-id")
        if session_id is not None and self.http_sessions.get(session_id) != server:
            return 404, {}, b""
        if method == "DELETE" and session_id is not None:
            del self.http_sessions[session_id]
            return 204, {}, b""
        if method != "POST":
            return 404, {}, b""
        message = parse_jsonrpc_bytes(body)
        if session_id is None and message.method != "initialize":
            return 404, {}, b""
        if message.method != "initialize" or message.kind is not MessageKind.REQUEST:
            return 404, {}, b""
        if not isinstance(message.params, dict):
            return 400, {}, b""
        version = message.params.get("protocolVersion")
        if not is_supported_protocol_version(version):
            return 400, {}, b""
        session_id = session_id or _secrets.token_hex(16)
        self.http_sessions[session_id] = server
        response = {
            "jsonrpc": "2.0",
            "id": message.id,
            "result": {
                "protocolVersion": version,
                "capabilities": {},
                "serverInfo": {"name": "drongod", "version": __version__},
            },
        }
        return (
            200,
            {"Content-Type": "application/json", "Mcp-Session-Id": session_id},
            json.dumps(response).encode(),
        )


def _parse_http_head(head: bytes) -> tuple[str, str, dict[str, str]]:
    first, *lines = head[:-4].decode("latin-1").split("\r\n")
    method, target, version = first.split(" ")
    if version != "HTTP/1.1":
        raise ValueError("invalid HTTP version")
    headers: dict[str, str] = {}
    for line in lines:
        name, sep, value = line.partition(":")
        name = name.lower()
        if (
            not sep
            or not re.fullmatch(r"[a-z0-9!#$%&'*+.^_`|~-]+", name)
            or name in headers
        ):
            raise ValueError("invalid or duplicate HTTP header")
        headers[name] = value.strip(" \t")
    return method, target, headers


def _http_head(status: int, headers: dict[str, str], length: int) -> bytes:
    lines = [f"HTTP/1.1 {status} {_REASONS.get(status, '?')}"]
    merged = dict(headers)
    merged.setdefault("Content-Length", str(length))
    merged.setdefault("Connection", "close")
    for name, value in merged.items():
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


# ---------------------------------------------------------------------------
# CLI commands


def run_daemon_start(
    *,
    drongo_home: Path,
    state_dir: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    detach: bool,
) -> int:
    """`drongo daemon start [--detach]`; foreground by default."""
    config = load_config(drongo_home / "drongo.yaml", cwd=cwd, env=env)
    socket_path = state_dir / SOCKET_FILENAME
    if socket_path.exists():
        raise ConfigError(
            f"Stale socket file '{socket_path}' already exists; remove it or run "
            "'drongo daemon stop'."
        )
    if detach:
        return _detach_and_spawn(drongo_home, state_dir, env, cwd, config.daemon)
    return asyncio.run(_serve_forever(drongo_home, state_dir, env, cwd, config.daemon))


async def _serve_forever(
    drongo_home: Path,
    state_dir: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None,
    daemon_config: DaemonConfig,
    *,
    ready=None,
) -> int:
    server = DaemonServer(
        drongo_home=drongo_home,
        state_dir=state_dir,
        env=env,
        cwd=cwd,
        stderr=sys.stderr,
    )
    try:
        return await server.serve(
            daemon_config=daemon_config, ready=ready, detached=ready is not None
        )
    except StateStoreError as exc:
        print(f"drongo: error: {exc}", file=sys.stderr)
        return EXIT_CONFLICT
    except (ConfigError, OSError) as exc:
        print(f"drongo: error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR


def _detach_and_spawn(drongo_home, state_dir, env, cwd, daemon_config) -> int:
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid > 0:
        os.close(write_fd)
        try:
            os.waitpid(pid, 0)
            result = os.read(read_fd, 1)
            if not result or result[0] != EXIT_OK:
                print("drongo daemon: detached startup failed", file=sys.stderr)
            return result[0] if result else EXIT_CONFIG_ERROR
        finally:
            os.close(read_fd)

    os.close(read_fd)
    os.setsid()
    if os.fork() > 0:
        os._exit(EXIT_OK)
    with open(os.devnull, "r+b", buffering=0) as devnull:
        for fd in (0, 1, 2):
            os.dup2(devnull.fileno(), fd)

    reported = False

    def ready(code: int) -> None:
        nonlocal reported
        try:
            os.write(write_fd, bytes([code]))
        finally:
            os.close(write_fd)
            reported = True

    code = EXIT_CONFIG_ERROR
    try:
        code = asyncio.run(
            _serve_forever(
                drongo_home,
                state_dir,
                env,
                cwd,
                daemon_config,
                ready=ready,
            )
        )
    finally:
        if not reported:
            ready(code)
        os._exit(code)


def _uds_control_request(
    state_dir: Path, payload: dict[str, Any], *, timeout_s: float = 5.0
) -> dict[str, Any] | None:
    """One synchronous control round-trip; None when the daemon is not running."""

    async def _roundtrip() -> dict[str, Any] | None:
        path = state_dir / SOCKET_FILENAME
        try:
            reader, writer = await asyncio.wait_for(
                open_daemon_connection(path), timeout=2
            )
        except FileNotFoundError:
            return None
        except (OSError, TimeoutError) as exc:
            raise ConfigError("Cannot authenticate or connect to drongod.") from exc
        try:
            writer.write(encode_control(payload))
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=timeout_s)
            control, _ = split_frame(line.strip())
            if not control:
                raise ValueError("missing control reply")
            return control
        except (ValueError, OSError, TimeoutError) as exc:
            raise ConfigError("Invalid or missing drongod reply.") from exc
        finally:
            writer.close()
            await asyncio.gather(writer.wait_closed(), return_exceptions=True)

    return asyncio.run(_roundtrip())


def run_daemon_stop(*, state_dir: Path) -> int:
    control = _uds_control_request(state_dir, {"op": "stop"})
    if control is None:
        print("drongo daemon: not running", file=sys.stderr)
        return 1
    if control.get("op") != "stop_ok":
        raise ConfigError("Unexpected drongod stop reply.")
    code = control["code"]
    if code == EXIT_OK:
        print("drongo daemon stopped", file=sys.stderr)
    return code


def run_daemon_status(*, state_dir: Path) -> int:
    control = _uds_control_request(state_dir, {"op": "status"})
    if control is None:
        print("drongo daemon: not running", file=sys.stderr)
        return 1
    if control.get("op") == "status_err":
        print("drongo daemon: state.db unavailable", file=sys.stderr)
        return control["code"]
    if control.get("op") != "status_ok":
        raise ConfigError("Unexpected drongod status reply.")
    entries = control["pool"]
    print(f"drongo daemon: running; {len(entries)} pooled instance(s)", file=sys.stderr)
    print(f"  UDS: {control['uds']}", file=sys.stderr)
    if control["http"]:
        print(f"  HTTP: {control['http']}", file=sys.stderr)
    for row in entries:
        idle = row.get("idle_for_ms")
        idle_text = "—" if idle is None else f"{idle:.0f}ms"
        flags = " drift-locked" if row.get("drift_locked") else ""
        print(
            f"  [{row['server']}] {row['isolation']} attachments={row['attachments']} "
            f"in_flight={row['in_flight']} idle={idle_text}{flags}",
            file=sys.stderr,
        )
    return EXIT_OK


def run_daemon_reload(*, state_dir: Path) -> int:
    control = _uds_control_request(state_dir, {"op": "reload"})
    if control is None:
        print("drongo daemon: not running", file=sys.stderr)
        return 1
    if control.get("op") == "reload_ok":
        print(
            f"drongo daemon reloaded; servers: {control.get('servers')}",
            file=sys.stderr,
        )
        return EXIT_OK
    print("drongo daemon: reload failed", file=sys.stderr)
    return control.get("code", EXIT_CONFIG_ERROR)
