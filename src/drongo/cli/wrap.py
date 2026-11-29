"""`drongo wrap <server> [--profile <name>]`: the stdio data-plane interception proxy.

The CLI is the only layer allowed to import runtime, transport, process, integrity and
storage together, so it is where they are composed. stdout carries JSON-RPC frames only;
every diagnostic goes to stderr or the audit stream.

Exit codes: 0 when the client closes (whatever the session's final state), 3 for an
invalid configuration, an undefined server, an unknown profile, or a `state.db` that is
corrupt, unsupported or otherwise unusable (never a silent fallback to memory,
SPEC-v0.2 §4.5).
"""

from __future__ import annotations

import asyncio
import os
import signal
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any

from drongo.cli.probe import build_remote_endpoint
from drongo.cli.servers import ServerStatus, compute_server_status, evaluate_local_exec
from drongo.config import (
    EXIT_CONFIG_ERROR,
    EXIT_OK,
    ConfigError,
    DrongoConfig,
    ResolvedEffectiveConfig,
    ServerConfig,
    load_config,
    lookup_local_exec_pin,
    resolve_effective_policy,
    resolve_server_secrets,
)
from drongo.config.resolver import workspace_launch_server
from drongo.config.redaction import RedactionRule
from drongo.integrity import (
    LOCK_FILENAME,
    STATE_OK,
    LayerDrift,
    LockEntry,
    check_host_binary_digest,
    compute_l1_launch_hash,
    diff_launch,
    host_platform_key,
    load_lock_if_present,
)
from drongo.protocol.errors import NetworkPolicyDenied
from drongo.transport.bridge import GatewayFrameReader
from drongo.process import spawn_server_stdio
from drongo.runtime.egress import mask_audit_fields
from drongo.runtime import (
    LaunchMode,
    RuntimeSession,
    UpstreamRequestError,
    decide_launch_mode,
    requires_upstream,
    run_stub_session,
)
from drongo.storage import (
    HEARTBEAT_INTERVAL_S,
    AuditSink,
    SQLiteWALStateStore,
    StateStoreError,
)
from drongo.transport import (
    RemoteUpstream,
    StdioFrameReader,
    StdioFrameWriter,
    StdioProtocolBridge,
    drain_stderr,
    open_stdio_streams,
    write_diagnostic,
)
from drongo.transport.daemon_link import (
    SOCKET_FILENAME,
    DaemonFrameReader,
    DaemonFrameWriter,
    encode_control,
    open_daemon_connection,
    split_frame,
)


def offline_drift_details(
    *,
    status: ServerStatus,
    locked: LockEntry,
    state_dir: Path,
    host_platform: str,
) -> list[str]:
    """Everything the offline gate checks before an upstream may be started.

    L1/L2 config drift, an artifact digest that does not describe the local executable,
    and local-exec pin drift or a missing pin (no silent TOFU). Remote upstreams have
    no local executable, so only the L1/L2 (incl. TLS channel evidence) story applies.
    """
    details = [
        f"{drift.layer}: {drift.detail}"
        for drift in diff_launch(
            locked, l1_launch_hash=status.l1_launch_hash, l2=status.l2.payload
        )
    ]
    if status.server.is_remote:
        return details

    digest_check = check_host_binary_digest(
        status.l2,
        host_platform=host_platform,
        local_sha256=status.local.sha256 if status.local is not None else None,
        local_error=status.local_error,
    )
    if digest_check is not None and digest_check[0] != STATE_OK:
        details.append(f"artifact digest {digest_check[0]}: {digest_check[1]}")

    local = evaluate_local_exec(status, lookup_local_exec_pin(state_dir, status.server.name))
    if local.state != STATE_OK:
        details.append(f"local-exec {local.state}: {local.detail.split(';')[0]}")
    return details


def decide_session(
    *,
    config: DrongoConfig,
    server_name: str,
    resolved: ResolvedEffectiveConfig,
    state_dir: Path,
    drongo_home: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None,
) -> tuple[LaunchMode, LockEntry | None, list[str]]:
    """Run the pre-launch offline gate; returns (mode, lock entry, drift details)."""
    lock = load_lock_if_present(drongo_home / LOCK_FILENAME)
    lock_entry = lock.servers.get(server_name) if lock is not None else None

    details: list[str] = []
    in_effective = server_name in resolved.effective_servers
    if in_effective and lock_entry is not None:
        status = compute_server_status(config.servers[server_name], env=env, cwd=cwd)
        details = offline_drift_details(
            status=status,
            locked=lock_entry,
            state_dir=state_dir,
            host_platform=host_platform_key(),
        )
    mode = decide_launch_mode(
        in_effective_set=in_effective,
        lock_entry=lock_entry,
        drifts=[LayerDrift("offline", detail) for detail in details],
    )
    return mode, lock_entry, details


async def _close_on_signal(stopped: asyncio.Event, bridge: StdioProtocolBridge) -> None:
    await stopped.wait()
    write_diagnostic(
        "termination signal received: closing the session and reclaiming the upstream",
        stderr=sys.stderr,
    )
    await bridge.close()


@contextmanager
def _graceful_termination() -> Iterator[asyncio.Event]:
    """Turn SIGTERM / SIGINT into an orderly shutdown that still reclaims the upstream.

    The upstream lives in its own session, so the default signal action would kill the
    proxy on the spot and leave it orphaned. (SIGKILL cannot be caught.)
    """
    loop = asyncio.get_running_loop()
    stopped = asyncio.Event()

    signals = (signal.SIGTERM, signal.SIGINT)
    for signum in signals:
        loop.add_signal_handler(signum, stopped.set)
    try:
        yield stopped
    finally:
        for signum in signals:
            loop.remove_signal_handler(signum)


async def _attach_daemon(
    *,
    state_dir: Path,
    server: ServerConfig,
    env: Mapping[str, str] | None,
    cwd: Path | None,
    session: RuntimeSession,
    profile_name: str,
    timeout_s: float = 2.0,
) -> tuple[DaemonFrameReader, DaemonFrameWriter, dict[str, str]] | None:
    """Attach this session to drongod's pooled instance (SPEC-v0.3 §1.3, §4).

    Returns the daemon-backed frame endpoints and the secrets used for the launch, or None when the
    daemon is not running (the caller decides between fallback and fail-closed).
    The resolved secret values travel over the same-UID 0600 socket and live only
    in the daemon's memory (it owns the upstream process)."""
    socket_path = state_dir / SOCKET_FILENAME
    try:
        raw_reader, raw_writer = await asyncio.wait_for(
            open_daemon_connection(socket_path), timeout=timeout_s
        )
    except (FileNotFoundError, ConnectionRefusedError):
        return None
    except (TimeoutError, OSError) as exc:
        raise ConfigError("Cannot authenticate or connect to drongod.") from exc

    daemon_writer = DaemonFrameWriter(raw_writer)
    try:
        secrets = resolve_server_secrets(server, env=env)
        await daemon_writer.write_control({
            "op": "attach",
            "server": server.name,
            "l1_launch_hash": compute_l1_launch_hash(server),
            "session_id": session.session_id,
            "workspace_path": os.path.realpath(cwd or os.getcwd()),
            "profile_name": profile_name,
            "secrets": secrets,
        })
        first = await asyncio.wait_for(raw_reader.readline(), timeout=timeout_s)
        control, _ = split_frame(first.strip())
        if control is None or control.get("op") != "attach_ok":
            raise ConfigError((control or {}).get("detail", "drongod refused the attachment."))
    except (TimeoutError, OSError, ValueError) as exc:
        await daemon_writer.close()
        raise ConfigError("drongod did not complete the attachment.") from exc
    except BaseException:
        await daemon_writer.close()
        raise
    pool_key = control["pool_key"]

    def on_control(control: dict) -> None:
        if control.get("op") == "egress_denied":
            raise NetworkPolicyDenied(dispatch_unknown=True)
        if control.get("op") == "pool_drift":
            session.apply_pool_drift(pool_key)
        if control.get("op") == "target_changed" and control.get("kind") in ("resource", "prompt"):
            session.on_target_changed(control["kind"], invalidate=False)
            raw_writer.write(encode_control({"op": "target_changed_ack", "kind": control["kind"], "epoch": control["epoch"]}))
        if control.get("op") == "list_changed":
            session.on_list_changed()
            raw_writer.write(encode_control({"op": "list_changed_ack", "epoch": control["epoch"]}))

    def report_drift() -> None:
        raw_writer.write(encode_control({"op": "session_drift"}))

    session.set_pool_drift_reporter(report_drift)
    return DaemonFrameReader(raw_reader, on_control=on_control), daemon_writer, secrets


async def _run_live(
    *,
    server: ServerConfig,
    env: Mapping[str, str] | None,
    cwd: Path | None,
    session: RuntimeSession,
    audit: AuditSink,
    client_reader: StdioFrameReader,
    client_writer: StdioFrameWriter,
    bridge_observer: Callable[[StdioProtocolBridge], None] | None = None,
    handle_signals: bool = True,
    daemon_endpoints: tuple[DaemonFrameReader, DaemonFrameWriter, dict[str, str]] | None = None,
) -> int:
    """Start the (already trusted and verified) upstream and run the guarded bridge.

    stdio servers spawn a scrubbed subprocess; remote upstreams connect over the
    v0.3 HTTP/SSE transports (SPEC-v0.3 §2); a drongod attachment relays to the
    daemon's pooled instance instead (§1.3, §4). Secrets resolve here, right before
    the upstream starts (missing -> Exit 3); the session holds them in memory only.
    """
    daemon_link = daemon_endpoints
    secrets = daemon_link[2] if daemon_link is not None else resolve_server_secrets(server, env=env)
    session.set_secrets(secrets)

    egress_denied = asyncio.Event()

    def on_egress_denied() -> None:
        egress_denied.set()
        audit.record("NETWORK_EGRESS_DENIED", outcome="DENIED", server=server.name, code=-32003)

    remote: RemoteUpstream | None = None
    stderr_task: asyncio.Task[None] | None = None
    if daemon_link is not None:
        upstream_reader = daemon_link[0]
        upstream_writer = daemon_link[1]

        async def reclaim_daemon_link() -> None:
            try:
                if server.sandbox is not None and server.sandbox.enabled:
                    await daemon_link[1].write_control({"op": "sandbox_timeout"})
            finally:
                await daemon_link[1].close()

        reclaim_upstream = reclaim_daemon_link
    elif server.is_remote:
        remote = RemoteUpstream(
            build_remote_endpoint(server, env=env, cwd=cwd, resolved_secrets=secrets,
                                  egress_denied=on_egress_denied),
            stderr=sys.stderr,
        )
        await remote.connect()
        upstream_reader = remote.frame_reader
        upstream_writer = remote.frame_writer
        reclaim_upstream = remote.aclose
    else:
        started = asyncio.get_running_loop().time()
        try:
            managed = await spawn_server_stdio(server, secrets=secrets, host_env=env, cwd=cwd,
                                               egress_denied=on_egress_denied)
        except OSError as exc:
            raise ConfigError(
                f"Cannot start upstream command '{server.command}' for server '{server.name}': {exc}"
            ) from exc
        if server.sandbox is not None and server.sandbox.enabled:
            try:
                audit.record(
                    "SANDBOX_STARTED", server=server.name,
                    duration_ms=(asyncio.get_running_loop().time() - started) * 1000,
                )
            except BaseException:
                await managed.terminate_process_group()
                raise
        upstream_reader = StdioFrameReader(managed.stdout)
        if server.egress is not None:
            upstream_reader = GatewayFrameReader(upstream_reader, egress_denied)
        upstream_writer = StdioFrameWriter(managed.stdin)
        reclaim_upstream = managed.terminate_process_group
        stderr_task = asyncio.create_task(drain_stderr(
                managed.stderr, stderr=sys.stderr,
                discard=server.sandbox is not None and server.sandbox.enabled,
            ))

    try:
        bridge = StdioProtocolBridge(
            client_reader=client_reader,
            client_writer=client_writer,
            upstream_reader=upstream_reader,
            upstream_writer=upstream_writer,
            stderr=sys.stderr,
            interceptor=session,
        )
        if bridge_observer is not None:
            bridge_observer(bridge)

        async def request_upstream(
            method: str, params: dict[str, Any] | None, *, timeout_ms: int
        ) -> Mapping[str, Any]:
            message = await bridge.send_internal_request(
                method, params, purpose="integrity-verification", timeout_ms=timeout_ms
            )
            if message.error is not None:
                raise UpstreamRequestError(
                    f"upstream answered '{method}' with error "
                    f"{message.error.get('code')}: {message.error.get('message')}"
                )
            if not isinstance(message.result, Mapping):
                raise UpstreamRequestError(f"upstream '{method}' result must be a JSON object")
            return message.result

        session.attach(
            send_to_client=bridge.client_writer.write_message,
            request_upstream=request_upstream,
            reclaim_upstream=reclaim_upstream,
            forward_client=bridge.forward_client_message,
        )
        signals = _graceful_termination() if handle_signals else nullcontext(None)
        with signals as stopped:
            signal_task = (
                asyncio.create_task(_close_on_signal(stopped, bridge)) if stopped is not None else None
            )
            try:
                await bridge.wait_closed()
                return EXIT_OK
            except (ConnectionError, BrokenPipeError) as exc:
                # The client went away mid-write: that is an ordinary close, not a failure.
                write_diagnostic(f"client connection closed: {exc}", stderr=sys.stderr)
                return EXIT_OK
            finally:
                if signal_task is not None:
                    signal_task.cancel()
                    await asyncio.gather(signal_task, return_exceptions=True)
    finally:
        await session.close()
        await bridge.close()
        if stderr_task is not None:
            stderr_task.cancel()
            await asyncio.gather(stderr_task, return_exceptions=True)
        if daemon_link is not None:
            # Daemon-backed upstream: only the UDS link closes; drongod owns the
            # pooled instance lifecycle.
            await daemon_link[1].close()
        elif remote is not None:
            # Remote connection teardown (no process group to reclaim).
            await remote.aclose()
        else:
            # Two-stage process-group reclamation (SIGTERM -> 1s -> SIGKILL) on
            # every exit path.
            await managed.terminate_process_group()


async def _heartbeat_loop(store: SQLiteWALStateStore, session_id: str, stopped: asyncio.Event) -> None:
    """Refresh the session row's heartbeat while the proxy is alive (SPEC-v0.2 §4.4)."""
    while not stopped.is_set():
        try:
            await asyncio.wait_for(stopped.wait(), timeout=HEARTBEAT_INTERVAL_S)
        except asyncio.TimeoutError:
            store.touch_heartbeat(session_id)


async def run_wrap(
    *,
    drongo_home: Path,
    state_dir: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    server_name: str,
    profile: str | None = None,
    client_reader: StdioFrameReader | None = None,
    client_writer: StdioFrameWriter | None = None,
    session_observer: Callable[[RuntimeSession], None] | None = None,
    bridge_observer: Callable[[StdioProtocolBridge], None] | None = None,
    daemon_mode: str = "auto",
    handle_signals: bool = True,
    redaction_rules: Callable[[], tuple[RedactionRule, ...]] | None = None,
) -> int:
    """Serve one MCP client session for `server_name` until it closes its side.

    `client_reader`/`client_writer` default to this process's stdio; the observers
    receive the RuntimeSession and the bridge (tests use them to inspect FSM state).

    The authoritative state store is opened first, and its crash sweep runs before any
    session is registered: a corrupt or unsupported `state.db` fails the whole command
    instead of degrading to an in-memory store.
    """
    try:
        store = SQLiteWALStateStore(
            state_dir, workspace_path=os.path.realpath(str(cwd)) if cwd is not None else None
        )
        store.sweep()
    except StateStoreError as exc:
        print(f"drongo: error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    config = load_config(drongo_home / "drongo.yaml", cwd=cwd, env=env)
    if server_name not in config.servers:
        raise ConfigError(
            f"Server '{server_name}' is not defined in drongo.yaml; "
            f"defined servers: {sorted(config.servers)}."
        )
    resolved = resolve_effective_policy(config, cwd=cwd, cli_profile=profile, env=env)
    mode, lock_entry, drift_details = decide_session(
        config=config,
        server_name=server_name,
        resolved=resolved,
        state_dir=state_dir,
        drongo_home=drongo_home,
        env=env,
        cwd=cwd,
    )

    rules = config.redaction + config.servers[server_name].redaction
    rule_source = redaction_rules if redaction_rules is not None else lambda: rules
    audit = AuditSink(config.defaults.audit_log, mask_fields=lambda fields: mask_audit_fields(fields, rule_source()))
    session = RuntimeSession(
        server_name=server_name,
        effective_policy=resolved.effective_policy,
        discovery_mode=config.profiles[resolved.user_profile_name].discovery_mode,
        launch_mode=mode,
        lock_entry=lock_entry,
        on_list_changed=config.defaults.on_list_changed,
        probe_timeout_ms=config.defaults.probe_timeout_ms,
        approval_timeout_ms=config.defaults.approval_timeout_ms,
        workspace=str(resolved.workspace_dir),
        audit=audit,
        store=store,
        drift_details=drift_details,
        redaction_rules=rule_source,
    )
    workspace = resolved.workspace_dir
    def workspace_identity():
        try:
            info = workspace.stat()
            return (info.st_dev, info.st_ino)
        except OSError:
            return None

    binding = workspace_identity()
    home = Path((os.environ if env is None else env).get("HOME", str(Path.home())))
    paths = (str(state_dir), str(drongo_home), *(str(home / name) for name in (".ssh", ".gnupg", ".aws")))
    launch_server = workspace_launch_server(config.servers[server_name], resolved.workspace_config)
    session.configure_target_safety(sensitive_paths=paths,
                                    workspace_valid=lambda: binding is not None and workspace_identity() == binding,
                                    resource_limited=bool(launch_server.sandbox and launch_server.sandbox.resources))
    if session_observer is not None:
        session_observer(session)
    heartbeat_stop = asyncio.Event()
    heartbeat_task = asyncio.create_task(_heartbeat_loop(store, session.session_id, heartbeat_stop))
    audit.record(
        "SESSION_START",
        server=server_name,
        session=session.session_id,
        mode=mode.value,
        profile=resolved.user_profile_name,
        profile_source=resolved.user_profile_source,
    )
    if client_reader is None or client_writer is None:
        raw_reader, raw_writer = await open_stdio_streams()
        client_reader = StdioFrameReader(raw_reader)
        client_writer = StdioFrameWriter(raw_writer)
    try:
        if requires_upstream(mode):
            daemon_endpoints: tuple | None = None
            if daemon_mode != "standalone":
                daemon_endpoints = await _attach_daemon(
                    state_dir=state_dir,
                    server=config.servers[server_name],
                    env=env,
                    cwd=cwd,
                    session=session,
                    profile_name=resolved.user_profile_name,
                )
                if daemon_endpoints is None and daemon_mode == "require":
                    raise ConfigError(
                        f"drongod is not running ({state_dir / SOCKET_FILENAME} absent "
                        "or unreachable); --require-daemon refuses to fall back "
                        "(fail-closed, SPEC-v0.3 §1.3)"
                    )
            return await _run_live(
                server=launch_server,
                env=env,
                cwd=cwd,
                session=session,
                audit=audit,
                client_reader=client_reader,
                client_writer=client_writer,
                bridge_observer=bridge_observer,
                daemon_endpoints=daemon_endpoints,
                handle_signals=handle_signals,
            )
        if daemon_mode == "require":
            try:
                _, writer = await asyncio.wait_for(
                    open_daemon_connection(state_dir / SOCKET_FILENAME), timeout=2
                )
            except (TimeoutError, OSError) as exc:
                raise ConfigError("drongod is unavailable (--require-daemon).") from exc
            await DaemonFrameWriter(writer).close()
        session.attach(send_to_client=client_writer.write_message)
        await run_stub_session(client_reader, client_writer, session)
        return EXIT_OK
    finally:
        heartbeat_stop.set()
        await asyncio.gather(heartbeat_task, return_exceptions=True)
        session.mark_closed()
        audit.close()
        store.close()
