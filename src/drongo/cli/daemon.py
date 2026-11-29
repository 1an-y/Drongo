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
import secrets as _secrets
import signal
import socket
import stat
import sys
from collections.abc import Mapping
from contextlib import closing
from functools import partial
from pathlib import Path
from typing import Any, TextIO

from drongo.cli.probe import build_remote_endpoint
from drongo.cli.servers import compute_server_status
from drongo.cli.wrap import offline_drift_details, run_wrap
from drongo.config import (
    EXIT_CONFIG_ERROR,
    EXIT_CONFLICT,
    EXIT_OK,
    ConfigError,
    DaemonConfig,
    DrongoConfig,
    ServerConfig,
    load_config,
)
from drongo.config.resolver import resolve_workspace_launch
from drongo.integrity import (
    IntegrityError,
    compute_l1_launch_hash,
    fingerprint_secrets,
    host_platform_key,
    load_lock_if_present,
)
from drongo.process import spawn_server_stdio
from drongo.runtime.egress import mask_audit_fields, mask_response
from drongo.storage.redact import redact
from drongo.protocol import (
    MAX_FRAME_BYTES,
    DrongoErrorCode,
    FrameTooLargeError,
    InvalidJsonRpcError,
    MessageKind,
    RequestRegistry,
    make_error_response,
    method_not_allowed_error,
    serialize_jsonrpc,
)
from drongo.protocol.errors import NetworkPolicyDenied
from drongo.transport.bridge import GatewayFrameReader
from drongo.protocol.policy_matrix import GOVERNED_METHODS, TARGET_CHANGED, TARGET_METHODS
from drongo.runtime import RuntimeSession
from drongo.runtime.pool import (
    InstancePool,
    PoolBindingError,
    PoolDriftLockedError,
    PoolEntry,
    PoolIdentity,
    PoolLease,
)
from drongo.storage import AuditSink, SQLiteWALStateStore, StateStoreError, redact
from drongo.storage.sqlite_state import ReplayCursorError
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
from drongo.transport.downstream_http import DownstreamHttp, HttpSession

_REAP_INTERVAL_S = 0.5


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
        self, pump: _InstancePump, lease: PoolLease, writer: asyncio.StreamWriter, session_id: str
    ) -> None:
        self.pump = pump
        self.lease = lease
        self.writer = writer
        self.session_id = session_id
        self.registry = RequestRegistry(allocate_upstream_id=partial(next, pump.ids))
        self.epoch = 0
        self.target_epochs = {"resource": 0, "prompt": 0}

    def write(self, data: bytes) -> None:
        if self.writer.transport.get_write_buffer_size() > MAX_FRAME_BYTES:
            self.writer.transport.abort()
        elif not self.writer.is_closing():
            self.writer.write(data)

    def response(self, payload: dict[str, Any]) -> None:
        self.write(serialize_jsonrpc(payload))

    async def forward(self, message) -> None:
        pump = self.pump
        pump.daemon._check_pool_workspace(pump.entry)
        if message.kind is MessageKind.REQUEST:
            if message.method in GOVERNED_METHODS and pump.daemon._frozen:
                self.response(make_error_response(message.id, DrongoErrorCode.POLICY_DENIED, "Drongo is frozen"))
                return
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
            kind = TARGET_METHODS.get(message.method)
            if kind is not None and self.target_epochs[kind] != pump.target_epochs[kind]:
                self.response(make_error_response(message.id, DrongoErrorCode.SERVER_NOT_READY,
                                                  "Target catalogue changed"))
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
        except NetworkPolicyDenied as exc:
            if message.kind is MessageKind.REQUEST:
                pump.pending.pop(entry.upstream_id, None)
                self.registry.drop_client_request(entry.upstream_id)
                self.lease.end_call()
                self.response(make_error_response(message.id, DrongoErrorCode.POLICY_DENIED, str(exc)))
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
        self.target_epochs = {"resource": 0, "prompt": 0}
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
            except NetworkPolicyDenied:
                self.broadcast_control({"op": "egress_denied"})
                self.task.cancel()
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
                elif message.method in TARGET_CHANGED:
                    kind = TARGET_CHANGED[message.method]
                    self.target_epochs[kind] += 1
                    with closing(SQLiteWALStateStore(self.daemon.state_dir)) as store:
                        store.invalidate_target_leases(self.entry.identity.server_name, kind)
                    self.broadcast_control({"op": "target_changed", "kind": kind, "epoch": self.target_epochs[kind]})
                # Other notifications have no reliably isolated recipient in a shared session.
                elif self.entry.identity.isolation == "per-session":
                    for attachment in self.attachments:
                        attachment.response(message.raw)
        except NetworkPolicyDenied:
            self.broadcast_control({"op": "egress_denied"})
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
        self._http: DownstreamHttp | None = None
        self._replay_store: SQLiteWALStateStore | None = None
        self._connections: set[asyncio.StreamWriter] = set()
        self._handlers: set[asyncio.Task] = set()
        self._owned_paths: list[Path] = []
        self._stop_waiters: set[asyncio.StreamWriter] = set()
        self._stop = asyncio.Event()
        self._emergency_lock = asyncio.Lock()
        self._frozen = False
        self._pool_generation = 0
        self._terminating = False
        self._uds_server: asyncio.base_events.Server | None = None
        self._http_server: asyncio.base_events.Server | None = None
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
        self._frozen = self._check_store()
        self._audit = self._make_audit(self.config)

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
                token = generate_token()
                self._write_lifecycle_file(TOKEN_FILENAME, token + "\n")
                self._replay_store = SQLiteWALStateStore(self.state_dir)
                self._replay_store.prune_replay()
                self._http = DownstreamHttp(
                    token,
                    self._run_http_session,
                    lambda name: name in self.config.servers,
                    replay=self._replay_store, cursor_error=ReplayCursorError,
                    filter_replay=self._filter_replay,
                )
                self._http_server = await asyncio.start_server(
                    self._accept_http, "127.0.0.1", http.bind_port
                )
            self._audit.record("DAEMON_START")
            if ready is not None:
                ready(EXIT_OK)
            self._log(f"listening on {path}")
            self._schedule(self._reap_loop(daemon_config.idle_ttl_ms))
            if self._replay_store is not None:
                self._schedule(self._prune_replay_loop())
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
            for entry in self.pool.entries():
                self._check_pool_workspace(entry)
            self.pool.reap_idle(idle_ttl_ms)
            if self._http is not None:
                await self._http.reap(idle_ttl_ms)

    async def _prune_replay_loop(self) -> None:
        while True:
            await asyncio.sleep(5)
            try:
                self._replay_store.prune_replay()
            except StateStoreError:
                self._log("SSE replay cleanup failed")

    async def _shutdown(self) -> None:
        for server in (self._uds_server, self._http_server):
            if server is not None:
                server.close()
        for writer in self._connections - self._stop_waiters:
            writer.transport.abort()
        for task in self._handlers:
            task.cancel()
        await asyncio.gather(*self._handlers, return_exceptions=True)
        if self._http is not None:
            await self._http.close()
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
            if self._replay_store is not None:
                self._replay_store.close()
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
        self._accept(self._http.handle, reader, writer)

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
        elif operation in ("freeze", "panic", "unfreeze"):
            reply = await self._emergency_control(operation, control)
        else:
            return
        writer.write(encode_control(reply))
        await writer.drain()

    def _check_store(self) -> bool:
        store = SQLiteWALStateStore(self.state_dir)
        try:
            store.sweep()
            return store.is_frozen()
        finally:
            store.close()

    async def _emergency_control(self, operation: str, control: dict) -> dict[str, Any]:
        reason = control.get("reason")
        if (reason is not None and (not isinstance(reason, str) or not reason.strip()
                                    or len(reason) > 1000)) or (operation == "unfreeze" and reason is None):
            return {"op": "emergency_err", "code": EXIT_CONFIG_ERROR}
        terminate = operation == "panic" or (
            operation == "freeze" and control.get("terminate_inflight") is True
        )
        async with self._emergency_lock:
            frozen = operation != "unfreeze"
            pumps = tuple(self.pumps.values()) if terminate else ()
            sessions = {
                attachment.session_id
                for pump in pumps
                for attachment in pump.attachments.union(pump.pending.values())
            }
            try:
                store = SQLiteWALStateStore(self.state_dir)
                try:
                    revoked, unknown = store.set_emergency_freeze(frozen, terminated_sessions=sessions)
                finally:
                    store.close()
                self._frozen = frozen
                if terminate:
                    self._pool_generation += 1
                    self._terminating = True
                    try:
                        for pump in pumps:
                            pump.entry.drift_locked = True
                            pump.task.cancel()
                        await self.pool.close()
                    finally:
                        self._terminating = False
                result = {
                    "frozen": frozen, "revoked_leases": revoked, "unknown_executions": unknown,
                }
                self._audit.record(
                    f"EMERGENCY_{operation.upper()}", **result,
                    reason_provided=reason is not None, terminate_inflight=terminate,
                )
            except (StateStoreError, OSError):
                return {"op": "emergency_err", "code": EXIT_CONFLICT}
            return redact({"op": "emergency_ok", **result})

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
                self._check_pool_workspace(entry)
                try:
                    self._check_launch(server, self._launch_cwd(entry.identity))
                except (ConfigError, IntegrityError):
                    self._fan_out_drift(entry)
            audit = self._make_audit(config)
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

    @staticmethod
    def _workspace_binding(workspace: str) -> tuple[str, int, int]:
        try:
            path = Path(workspace).resolve(strict=True)
            info = path.stat()
        except (OSError, RuntimeError) as exc:
            raise ConfigError("Cannot resolve sandbox workspace.") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise ConfigError("Sandbox workspace must be a directory.")
        return str(path), info.st_dev, info.st_ino

    def _check_pool_workspace(self, entry: PoolEntry) -> None:
        binding = entry.identity.sandbox_workspace
        if binding is None or entry.drift_locked:
            return
        try:
            if self._workspace_binding(binding[0]) == binding:
                server = self.config.servers[entry.identity.server_name]
                launch_server = resolve_workspace_launch(server, Path(binding[0]), self.env)
                sandbox = launch_server.sandbox
                effective = self._effective_launch_hash(launch_server)
                resources = tuple(sorted(sandbox.resources.items())) if sandbox is not None else ()
                if effective == entry.identity.effective_launch_hash and resources == entry.identity.sandbox_resources:
                    return
        except (ConfigError, KeyError):
            pass
        self._fan_out_drift(entry)

    @staticmethod
    def _effective_launch_hash(server: ServerConfig) -> str | None:
        if server.egress is not None or (server.sandbox and server.sandbox.seccomp is not None):
            return compute_l1_launch_hash(server)
        return None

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
        session_id = control.get("session_id")
        generation = self._pool_generation
        try:
            if self._terminating or not isinstance(session_id, str) or not session_id:
                raise ConfigError("Invalid or unavailable daemon attachment.")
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
            workspace = os.path.realpath(workspace)
            launch_server = resolve_workspace_launch(server, Path(workspace), self.env)
            sandboxed = server.sandbox is not None and server.sandbox.enabled
            binding = None
            if (sandboxed or server.egress is not None) and server.isolation in {"per-session", "per-workspace"}:
                binding = self._workspace_binding(workspace)
            identity = PoolIdentity(
                name,
                launch_hash,
                fingerprint_secrets(values),
                server.isolation,
                session_id,
                workspace,
                control.get("profile_name"),
                sandbox_workspace=binding,
                sandboxed=sandboxed,
                sandbox_resources=(tuple(sorted(launch_server.sandbox.resources.items()))
                                   if sandboxed else ()),
                effective_launch_hash=self._effective_launch_hash(launch_server),
            )
            cwd = self._launch_cwd(identity)
            try:
                self._check_launch(server, cwd)
            except (ConfigError, IntegrityError):
                entry = self.pool.find(identity)
                if entry is not None and sandboxed:
                    self._fan_out_drift(entry)
                raise

            async def factory(_key: str):
                handle, close = await self._spawn_instance(launch_server, values, cwd)
                try:
                    if binding is not None and self._workspace_binding(workspace) != binding:
                        raise ConfigError("Sandbox workspace changed during launch.")
                except BaseException:
                    await close()
                    raise
                return handle, close

            lease, _ = await self.pool.attach(identity, factory)
        except (
            ConfigError,
            KeyError,
            PoolBindingError,
            TypeError,
            ValueError,
            OSError,
            TimeoutError,
            RemoteTransportError,
            PoolDriftLockedError,
            IntegrityError,
        ) as exc:
            if isinstance(exc, PoolBindingError):
                self._fan_out_drift(exc.entry)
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
        if generation != self._pool_generation:
            lease.release()
            self.pool.discard(entry)
            return
        if self.config.servers.get(name) != server:
            lease.release()
            self._fan_out_drift(entry)
            return
        pump = self.pumps.get(entry.pool_key)
        if pump is None or pump.entry is not entry:
            pump = _InstancePump(self, entry)
            self.pumps[entry.pool_key] = pump
        attachment = _Attachment(pump, lease, writer, session_id)
        attachment.epoch = pump.epoch
        attachment.target_epochs.update(pump.target_epochs)
        pump.attachments.add(attachment)

        def on_control(payload):
            if payload.get("op") == "target_changed_ack":
                kind = payload.get("kind")
                if isinstance(kind, str) and kind in pump.target_epochs and payload.get("epoch") == pump.target_epochs[kind]:
                    attachment.target_epochs[kind] = pump.target_epochs[kind]
            if payload.get("op") == "sandbox_timeout" and entry.identity.sandboxed:
                self.pool.discard(entry)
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
        denied = asyncio.Event()

        def on_egress_denied() -> None:
            denied.set()
            if self._audit is not None:
                self._audit.record("NETWORK_EGRESS_DENIED", outcome="DENIED", server=server.name, code=-32003)

        if server.is_remote:
            endpoint = build_remote_endpoint(
                server, env=self.env, cwd=cwd, resolved_secrets=values, egress_denied=on_egress_denied
            )
            upstream = RemoteUpstream(endpoint, stderr=self._stderr)
            try:
                await asyncio.wait_for(upstream.connect(), timeout=10)
            except BaseException:
                await upstream.aclose()
                raise
            return upstream, upstream.aclose

        started = asyncio.get_running_loop().time()
        managed = await spawn_server_stdio(server, secrets=values, host_env=self.env, cwd=cwd,
                                           egress_denied=on_egress_denied)
        if self._audit is not None and server.sandbox is not None and server.sandbox.enabled:
            try:
                self._audit.record(
                    "SANDBOX_STARTED", server=server.name,
                    duration_ms=(asyncio.get_running_loop().time() - started) * 1000,
                )
            except BaseException:
                await managed.terminate_process_group()
                raise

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

        reader = StdioFrameReader(managed.stdout)
        if server.egress is not None:
            reader = GatewayFrameReader(reader, denied)
        return _StdioHandle(reader, StdioFrameWriter(managed.stdin)), close

    def _fan_out_drift(self, entry: PoolEntry) -> None:
        pump = self.pumps.get(entry.pool_key)
        if entry.drift_locked or (pump is not None and pump.entry is not entry):
            return
        self.pool.mark_drift(entry)
        if entry.identity.sandboxed:
            try:
                store = SQLiteWALStateStore(self.state_dir)
                try:
                    store.invalidate_server_leases(entry.identity.server_name)
                finally:
                    store.close()
            except StateStoreError:
                self._log("Unable to invalidate leases for drifted sandbox pool")
        if pump is not None:
            pump.broadcast_control({"op": "pool_drift"})

    async def _run_http_session(self, name: str, frames: HttpSession) -> int:
        def configure_egress(runtime: RuntimeSession) -> None:
            frames.redact = runtime.redact_outbound

        return await run_wrap(
            drongo_home=self.drongo_home,
            state_dir=self.state_dir,
            env=self.env,
            cwd=self.cwd,
            server_name=name,
            client_reader=frames,
            client_writer=frames,
            session_observer=configure_egress,
            daemon_mode="require",
            handle_signals=False,
            redaction_rules=lambda: self._redaction_rules(name),
        )

    def _redaction_rules(self, name: str):
        server = self.config.servers.get(name)
        return self.config.redaction + (server.redaction if server else ())

    @staticmethod
    def _make_audit(config: DrongoConfig) -> AuditSink:
        def transform(fields):
            server = config.servers.get(fields.get('server'))
            return mask_audit_fields(fields, config.redaction + (server.redaction if server else ()))

        return AuditSink(config.defaults.audit_log, mask_fields=transform)

    def _filter_replay(self, server: str, data: bytes) -> bytes:
        rules = self._redaction_rules(server)
        if not rules:
            return data
        payload = mask_response(redact(json.loads(data), scrub_keys=True), rules)
        return serialize_jsonrpc(payload).rstrip(b'\n')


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


def run_emergency(*, state_dir: Path, operation: str, reason: str | None,
                  terminate_inflight: bool, as_json: bool) -> int:
    if (operation == "unfreeze" and reason is None) or (
        reason is not None and (not reason.strip() or len(reason) > 1000)
    ):
        print("drongo: --reason must contain 1 to 1000 characters.", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    try:
        path = state_dir / SOCKET_FILENAME
        mode = path.lstat().st_mode
        if not stat.S_ISSOCK(mode) or stat.S_IMODE(mode) != 0o600:
            raise ConfigError("Invalid drongod control socket.")
        reply = _uds_control_request(state_dir, {
            "op": operation, "reason": reason, "terminate_inflight": terminate_inflight,
        }, timeout_s=30)
    except (OSError, ConfigError):
        reply = None
    if reply is None or reply.get("op") != "emergency_ok":
        print("drongo: emergency control could not be confirmed.", file=sys.stderr)
        return EXIT_CONFLICT
    result = {key: reply.get(key) for key in ("frozen", "revoked_leases", "unknown_executions")}
    if type(result["frozen"]) is not bool or any(
        type(result[key]) is not int or result[key] < 0
        for key in ("revoked_leases", "unknown_executions")
    ):
        print("drongo: invalid emergency control reply.", file=sys.stderr)
        return EXIT_CONFLICT
    if as_json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(f"Drongo {'frozen' if result['frozen'] else 'unfrozen'}"
              f" | revoked leases {result['revoked_leases']}"
              f" | UNKNOWN executions {result['unknown_executions']}")
    return EXIT_OK
