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
from collections.abc import Awaitable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from drongo import __version__
from drongo.config import ServerConfig, build_placeholder_context, resolve_server_secrets
from drongo.config.errors import EXIT_PROBE_TIMEOUT
from drongo.integrity import IntegrityError, collect_all_tools
from drongo.process import (
    ProcessTimeoutError,
    run_with_watchdog,
    spawn_stdio_process,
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
from drongo.protocol.errors import InvalidJsonRpcError, ProtocolError
from drongo.protocol.jsonrpc import JsonRpcMessage
from drongo.transport import StdioFrameReader, StdioFrameWriter, drain_stderr, write_diagnostic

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


class UpstreamProbe:
    """One-request-at-a-time JSON-RPC session over an upstream's stdio frames."""

    def __init__(
        self,
        *,
        reader: StdioFrameReader,
        writer: StdioFrameWriter,
        stderr: TextIO | None = None,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._stderr = stderr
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
        self._failure = exc
        self.registry.cancel_all_internal(
            ProbeFailureError(f"upstream session failed: {exc}")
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
) -> ProbeResult:
    """Start the upstream, negotiate the protocol, and collect every tools/list page.

    `timeout_ms` (probe_timeout_ms) is the probe's *total* budget: it is fixed on entry
    and shared by `initialize` and all tools/list pages. When it runs out the whole
    process group is reclaimed and ProcessTimeoutError (Exit Code 4) is raised.
    """
    context = build_placeholder_context(cwd=cwd, env=env)
    command = server.expand_command(context)
    args = server.expand_args(context)
    # Secrets resolve lazily, right before this server is launched (missing -> Exit Code 3).
    secrets = resolve_server_secrets(server, env=env)

    try:
        managed = await spawn_stdio_process(
            command,
            args,
            env_allowlist=server.env_allowlist,
            env=server.expand_env(context),
            secrets=secrets,
            host_env=env,
            cwd=cwd,
        )
    except OSError as exc:
        raise ProbeFailureError(
            f"cannot start upstream command '{command}' for server '{server.name}': {exc}"
        ) from exc

    stderr_task: asyncio.Task[None] | None = None
    session: UpstreamProbe | None = None
    try:
        if managed.stdout is None or managed.stdin is None:
            raise ProbeFailureError("upstream was started without piped stdio")
        if managed.stderr is not None:
            stderr_task = asyncio.create_task(drain_stderr(managed.stderr, stderr=sys.stderr))
        session = UpstreamProbe(
            reader=StdioFrameReader(managed.stdout),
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
