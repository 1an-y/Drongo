"""Online upstream probe: composes M02 process + transport + protocol, and feeds integrity.

`integrity` must not import `transport`/`process` (dependency DAG), so this module owns
the I/O half of probing: spawn the scrubbed subprocess, speak JSON-RPC over stdio frames
with registry-translated IDs, and inject the `fetch_page` transport capability into
integrity's max_pages-bounded pagination loop.
"""

from __future__ import annotations

import asyncio
import math
import sys
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from drongo import __version__
from drongo.config import (
    ServerConfig,
    build_placeholder_context,
    expand_placeholders,
    resolve_server_secrets,
)
from drongo.config.errors import EXIT_PROBE_TIMEOUT
from drongo.config.resolver import resolve_workspace_launch
from drongo.integrity import IntegrityError, collect_all_tools
from drongo.process import (
    ProcessTimeoutError,
    run_with_watchdog,
    spawn_server_stdio,
)
from drongo.protocol import (
    SUPPORTED_PROTOCOL_VERSIONS,
    Direction,
    MessageKind,
    MethodAction,
    RequestRegistry,
    UnsupportedProtocolVersionError,
    evaluate_method_policy,
    method_not_allowed_error,
    prune_initialize_result,
)
from drongo.protocol.errors import InvalidJsonRpcError, NetworkPolicyDenied, ProtocolError
from drongo.storage import AuditSink
from drongo.protocol.jsonrpc import JsonRpcMessage
from drongo.transport import (
    RemoteEndpoint,
    StdioFrameReader,
    StdioFrameWriter,
    drain_stderr,
    write_diagnostic,
)

# The probe always offers the newest whitelisted version; the server may negotiate down.
REQUESTED_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[-1]


class ProbeFailureError(Exception):
    """Upstream could not be started, negotiated, or enumerated within the probe budget."""

    exit_code: int = EXIT_PROBE_TIMEOUT


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """Complete, validated output of one upstream probe."""

    protocol_version: str
    capabilities: dict[str, Any]
    tools: list[dict[str, Any]]
    pages: int
    # v0.3: upstream-declared serverInfo captured from the initialize response;
    # recorded as remote channel evidence in the lock's L2 payload (SPEC-v0.3 §8).
    server_info: dict[str, str] | None = None


class UpstreamProbe:
    """One-request-at-a-time JSON-RPC session over an upstream's stdio frames."""

    def __init__(
        self,
        *,
        reader: StdioFrameReader,
        writer: StdioFrameWriter,
        stderr: TextIO | None = None,
        transport_failure: Callable[[], Exception | None] | None = None,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._stderr = stderr
        # Remote transports own their failure cause (redirect refusal, TLS fault,
        # HTTP error); an EOF must surface that cause, not a generic close.
        self._transport_failure = transport_failure
        self.registry = RequestRegistry()
        self._pump_task: asyncio.Task[None] | None = None
        self._failure: Exception | None = None

    def start(self) -> None:
        """Start the single upstream reader task (idempotent)."""
        if self._pump_task is None:
            self._pump_task = asyncio.create_task(self._pump(), name="drongo-probe-upstream")

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        """Send a JSON-RPC notification (no id) upstream."""
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        await self._writer.write_message(payload)

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> JsonRpcMessage:
        """Send a request under a fresh registry ID and await its response.

        The caller owns the timeout (run_with_watchdog), which also reclaims the process.
        """
        if self._failure is not None:
            # The reader is gone: nothing would ever answer, so fail now instead of hanging.
            raise ProbeFailureError(f"upstream session failed: {self._failure}")
        upstream_id, future = self.registry.register_internal_request(purpose=method)
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": upstream_id, "method": method}
        if params is not None:
            payload["params"] = params
        try:
            await self._writer.write_message(payload)
            message = await future
        except BaseException:
            self.registry.drop_internal_request(upstream_id)
            if future.done() and not future.cancelled():
                future.exception()  # mark retrieved: nobody will await it anymore
            elif not future.done():
                future.cancel()
            raise

        if message.error is not None:
            error = message.error
            raise ProbeFailureError(
                f"upstream answered '{method}' with JSON-RPC error "
                f"{error.get('code')}: {error.get('message')}"
            )
        return message

    def _fail_pending(self, exc: Exception) -> None:
        # Keep the FIRST failure: an EOF caused by a redirect refusal or TLS fault
        # must not be re-labeled as a generic "closed its stdout".
        if self._failure is None:
            self._failure = exc
        self.registry.cancel_all_internal(
            ProbeFailureError(f"upstream session failed: {self._failure}")
        )

    async def _pump(self) -> None:
        """Read upstream frames: route responses by registry ID, apply the M02 policy matrix."""
        try:
            while True:
                try:
                    message = await self._reader.read_message()
                except InvalidJsonRpcError as exc:
                    write_diagnostic(
                        f"probe: dropped invalid upstream JSON-RPC frame: {exc}",
                        stderr=self._stderr,
                    )
                    continue

                if message is None:
                    transport_failure = (
                        self._transport_failure() if self._transport_failure else None
                    )
                    if transport_failure is not None:
                        # The transport already recorded the true cause (redirect,
                        # TLS fault, HTTP error); surface it instead of the plain EOF.
                        raise ProbeFailureError(
                            f"upstream session failed: {transport_failure}"
                        )
                    raise ProbeFailureError(
                        "upstream closed its stdout before the probe completed"
                    )

                if message.kind is MessageKind.RESPONSE:
                    origin, _entry = self.registry.resolve_upstream_response(message)
                    if origin == "unknown":
                        write_diagnostic(
                            f"probe: dropped unmatched upstream response id={message.id!r}",
                            stderr=self._stderr,
                        )
                    continue

                decision = evaluate_method_policy(Direction.SERVER_TO_CLIENT, message)
                if decision.action is MethodAction.DENY:
                    # Reverse server requests are answered upstream, never acted on.
                    await self._writer.write_message(
                        method_not_allowed_error(message.id, message.method)
                    )
                    continue
                write_diagnostic(
                    f"probe: dropped upstream notification '{message.method}'",
                    stderr=self._stderr,
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # any reader death must fail the in-flight request
            self._fail_pending(exc)

    async def close(self) -> None:
        """Stop the reader task and close the upstream's stdin."""
        if self._pump_task is not None:
            self._pump_task.cancel()
            await asyncio.gather(self._pump_task, return_exceptions=True)
            self._pump_task = None
        await self._writer.close()


async def probe_server(
    server: ServerConfig,
    *,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    timeout_ms: int,
    audit_path: Path | None = None,
) -> ProbeResult:
    """Start the upstream, negotiate the protocol, and collect every tools/list page.

    `timeout_ms` (probe_timeout_ms) is the probe's *total* budget: it is fixed on entry
    and shared by `initialize` and all tools/list pages. When it runs out the whole
    process group is reclaimed and ProcessTimeoutError (Exit Code 4) is raised.
    """
    launch_server = (resolve_workspace_launch(server, cwd, env)
                     if server.egress is not None or (server.sandbox and (server.sandbox.resources or server.sandbox.seccomp))
                     else server)

    def denied() -> None:
        if audit_path is not None:
            with AuditSink(audit_path) as audit:
                audit.record("NETWORK_EGRESS_DENIED", outcome="DENIED", server=server.name, code=-32003)

    if server.is_remote:
        return await _probe_remote_server(launch_server, env=env, cwd=cwd,
                                          timeout_ms=timeout_ms, egress_denied=denied)
    return await _probe_stdio_server(launch_server, env=env, cwd=cwd,
                                     timeout_ms=timeout_ms, egress_denied=denied)


def build_remote_endpoint(
    server: ServerConfig,
    *,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    resolved_secrets: Mapping[str, str] | None = None,
    attach_oauth: bool = True,
    egress_denied: Callable[[], None] | None = None,
) -> RemoteEndpoint:
    """Prepare the plain-value endpoint the remote transports consume.

    transport/ must not import config/integrity (dependency DAG), so the URL is
    normalized here (integrity), headers are placeholder-expanded here, and secrets
    are resolved lazily here — the resolved values only ever live in memory.
    """
    from drongo.integrity import normalize_remote_url

    context = build_placeholder_context(cwd=cwd, env=env)
    headers = {
        name: expand_placeholders(
            value,
            context,
            field_name=f"servers.{server.name}.headers.{name}",
        )
        for name, value in server.headers.items()
    }
    ca_bundle = None
    if server.ca_bundle is not None:
        ca_bundle = expand_placeholders(
            server.ca_bundle,
            context,
            field_name=f"servers.{server.name}.ca_bundle",
        )
    endpoint = RemoteEndpoint(
        url=normalize_remote_url(server.url or ""),
        transport=server.transport,
        headers=headers,
        secrets=(resolve_server_secrets(server, env=env) if resolved_secrets is None else dict(resolved_secrets)),
        ca_bundle=ca_bundle,
        tls_spki_sha256=server.tls_spki_sha256,
        egress_permits=server.egress.permits if server.egress is not None else None,
        egress_denied=egress_denied,
    )

    if attach_oauth and server.oauth is not None and server.oauth.enabled:
        from drongo.cli.auth import authenticated_endpoint

        return authenticated_endpoint(server, endpoint, env)
    return endpoint


async def _probe_remote_server(
    server: ServerConfig,
    *,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    timeout_ms: int,
    egress_denied: Callable[[], None] | None = None,
) -> ProbeResult:
    """Probe a remote upstream over Streamable HTTP / legacy SSE (SPEC-v0.3 §2).

    The probe budget is the same shared-deadline discipline as stdio: `initialize`
    and every tools/list page share the remaining time; transport failures (redirect,
    pin mismatch, HTTP errors) surface as ProbeFailureError (Exit Code 4).
    """
    from drongo.transport import RemoteTransportError, RemoteUpstream

    endpoint = build_remote_endpoint(server, env=env, cwd=cwd, egress_denied=egress_denied)
    upstream = RemoteUpstream(endpoint, stderr=sys.stderr)
    try:
        try:
            await upstream.connect()
        except (RemoteTransportError, NetworkPolicyDenied) as exc:
            raise ProbeFailureError(
                f"probe of server '{server.name}' failed: {exc}"
            ) from exc
        session = UpstreamProbe(
            reader=upstream.frame_reader,
            writer=upstream.frame_writer,
            stderr=sys.stderr,
            transport_failure=upstream.current_failure,
        )
        session.start()
        try:
            deadline = time.monotonic() + timeout_ms / 1000.0

            def remaining_ms() -> int:
                return max(0, math.ceil((deadline - time.monotonic()) * 1000.0))

            async def fetch_page(cursor: str | None) -> Mapping[str, Any]:
                params = {"cursor": cursor} if cursor is not None else None
                return (await session.request("tools/list", params)).result

            async def within_budget(awaitable: Awaitable[Any]) -> Any:
                try:
                    async with asyncio.timeout(remaining_ms() / 1000.0):
                        return await awaitable
                except TimeoutError:
                    raise ProbeFailureError(
                        f"probe of server '{server.name}' exceeded its total budget of "
                        f"{timeout_ms} ms (shared by initialize and all tools/list pages)"
                    ) from None

            init_message = await within_budget(
                session.request(
                    "initialize",
                    {
                        "protocolVersion": REQUESTED_PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": {"name": "drongo-probe", "version": __version__},
                    },
                )
            )
            init_result = init_message.result
            if not isinstance(init_result, dict):
                raise ProbeFailureError("upstream 'initialize' result must be a JSON object")
            try:
                prune_initialize_result(init_result)
            except UnsupportedProtocolVersionError as exc:
                raise ProbeFailureError(
                    f"upstream negotiated MCP protocolVersion {exc.version!r}, which is "
                    f"outside the whitelist {list(SUPPORTED_PROTOCOL_VERSIONS)}"
                ) from exc
            capabilities = init_result.get("capabilities")
            if capabilities is None:
                capabilities = {}
            if not isinstance(capabilities, dict):
                raise ProbeFailureError(
                    "upstream 'initialize' result field 'capabilities' must be a JSON object"
                )

            await session.notify("notifications/initialized")
            collection = await within_budget(collect_all_tools(fetch_page))
            return ProbeResult(
                protocol_version=init_result["protocolVersion"],
                capabilities=capabilities,
                tools=collection.tools,
                pages=collection.pages,
                server_info=_extract_server_info(init_result),
            )
        except (RemoteTransportError, NetworkPolicyDenied) as exc:
            raise ProbeFailureError(str(exc)) from exc
        finally:
            await session.close()
    finally:
        await upstream.aclose()


def _extract_server_info(init_result: Mapping[str, Any]) -> dict[str, str] | None:
    """The upstream-declared serverInfo, kept only as string name/version evidence."""
    raw = init_result.get("serverInfo")
    if not isinstance(raw, Mapping):
        return None
    info = {str(key): str(value) for key, value in raw.items()}
    return info or None


async def _probe_stdio_server(
    server: ServerConfig,
    *,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    timeout_ms: int,
    egress_denied: Callable[[], None] | None = None,
) -> ProbeResult:
    # Secrets resolve lazily, right before this server is launched (missing -> Exit Code 3).
    secrets = resolve_server_secrets(server, env=env)

    denied = asyncio.Event()

    def record_denial() -> None:
        denied.set()
        if egress_denied is not None:
            egress_denied()

    try:
        managed = await spawn_server_stdio(server, secrets=secrets, host_env=env, cwd=cwd,
                                           egress_denied=record_denial)
    except OSError as exc:
        raise ProbeFailureError(
            f"cannot start upstream command '{server.command}' for server '{server.name}': {exc}"
        ) from exc

    stderr_task: asyncio.Task[None] | None = None
    session: UpstreamProbe | None = None
    try:
        if managed.stdout is None or managed.stdin is None:
            raise ProbeFailureError("upstream was started without piped stdio")
        if managed.stderr is not None:
            stderr_task = asyncio.create_task(drain_stderr(
                managed.stderr, stderr=sys.stderr,
                discard=server.sandbox is not None and server.sandbox.enabled,
            ))
        reader = StdioFrameReader(managed.stdout)
        if server.egress is not None:
            from drongo.transport.bridge import GatewayFrameReader

            reader = GatewayFrameReader(reader, denied)
        session = UpstreamProbe(
            reader=reader,
            writer=StdioFrameWriter(managed.stdin),
            stderr=sys.stderr,
        )
        session.start()

        # One total budget per server probe: `initialize` and every tools/list page share
        # the remaining time, so slow-drip pagination cannot stretch the probe (SPEC 4.4).
        deadline = time.monotonic() + timeout_ms / 1000.0

        def remaining_ms() -> int:
            return max(0, math.ceil((deadline - time.monotonic()) * 1000.0))

        async def fetch_page(cursor: str | None) -> Mapping[str, Any]:
            params = {"cursor": cursor} if cursor is not None else None
            return (await session.request("tools/list", params)).result

        async def within_budget(awaitable: Awaitable[Any]) -> Any:
            try:
                return await run_with_watchdog(managed, awaitable, timeout_ms=remaining_ms())
            except ProcessTimeoutError as exc:
                raise ProcessTimeoutError(
                    timeout_ms,
                    message=(
                        f"probe of server '{server.name}' exceeded its total budget of "
                        f"{timeout_ms} ms (shared by initialize and all tools/list pages)"
                    ),
                ) from exc

        init_message = await within_budget(
            session.request(
                "initialize",
                {
                    "protocolVersion": REQUESTED_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "drongo-probe", "version": __version__},
                },
            )
        )
        init_result = init_message.result
        if not isinstance(init_result, dict):
            raise ProbeFailureError("upstream 'initialize' result must be a JSON object")
        try:
            prune_initialize_result(init_result)
        except UnsupportedProtocolVersionError as exc:
            raise ProbeFailureError(
                f"upstream negotiated MCP protocolVersion {exc.version!r}, which is "
                f"outside the whitelist {list(SUPPORTED_PROTOCOL_VERSIONS)}"
            ) from exc
        capabilities = init_result.get("capabilities")
        if capabilities is None:
            capabilities = {}
        if not isinstance(capabilities, dict):
            raise ProbeFailureError(
                "upstream 'initialize' result field 'capabilities' must be a JSON object"
            )

        await session.notify("notifications/initialized")
        collection = await within_budget(collect_all_tools(fetch_page))
        return ProbeResult(
            protocol_version=init_result["protocolVersion"],
            capabilities=capabilities,
            tools=collection.tools,
            pages=collection.pages,
        )
    except (ProcessTimeoutError, IntegrityError):
        raise
    except (OSError, ProtocolError, ProbeFailureError, RuntimeError) as exc:
        raise ProbeFailureError(f"probe of server '{server.name}' failed: {exc}") from exc
    finally:
        if session is not None:
            await session.close()
        if stderr_task is not None:
            stderr_task.cancel()
            await asyncio.gather(stderr_task, return_exceptions=True)
        await managed.terminate_process_group()
