"""Full-duplex stdio JSON-RPC bridge enforcing M02 protocol policy, ID translation, and framing.

The bridge owns framing, the method policy matrix and ID translation. Runtime decisions
(FSM, integrity verification) are made by an injected `interceptor` so that `transport`
never imports `runtime` (and vice versa). Without an interceptor the bridge behaves
exactly as it did in M02: it forwards what the matrix allows.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Mapping
from typing import Any, Protocol, TextIO

from drongo.protocol import (
    JSONRPC_INTERNAL_ERROR,
    Direction,
    DrongoErrorCode,
    FrameTooLargeError,
    InvalidJsonRpcError,
    JsonRpcMessage,
    MessageKind,
    MethodAction,
    MethodPolicyDecision,
    RequestRegistry,
    UnsupportedProtocolVersionError,
    evaluate_method_policy,
    make_error_response,
    method_not_allowed_error,
    prune_initialize_result,
    unsupported_protocol_version_error,
)
from drongo.protocol.errors import NetworkPolicyDenied
from drongo.protocol.policy_matrix import GOVERNED_METHODS, TARGET_CHANGED, TARGET_METHODS
from drongo.transport.stdio import StdioFrameReader, StdioFrameWriter, write_diagnostic


class GatewayFrameReader:
    """Interrupt a frame read when the sandbox gateway denies an outbound connection."""

    def __init__(self, reader, denied: asyncio.Event):
        self.reader = reader
        self.denied = denied

    async def read_message(self):
        read = asyncio.create_task(self.reader.read_message())
        denial = asyncio.create_task(self.denied.wait())
        try:
            await asyncio.wait((read, denial), return_when=asyncio.FIRST_COMPLETED)
            if self.denied.is_set():
                raise NetworkPolicyDenied(dispatch_unknown=True)
            return read.result()
        finally:
            for task in (read, denial):
                if not task.done():
                    task.cancel()
            await asyncio.gather(read, denial, return_exceptions=True)


class BridgeInterceptor(Protocol):
    """Hooks supplied by the runtime; transport calls them and never imports their owner.

    Every hook is synchronous so that classification happens at message-arrival time.
    `intercept_client_message` returns a payload to send back, a coroutine that answers
    later, or None to let the bridge forward the message.
    """

    def intercept_client_message(
        self, message: JsonRpcMessage
    ) -> Mapping[str, Any] | Awaitable[None] | None: ...

    def on_client_response(
        self, client_id: Any, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Close the dispatch ledger and redact injected secrets from a `tools/call`
        response before it reaches the client; returns the payload to write
        (SPEC-v0.2 §6.2, §7)."""
        ...

    def on_handshake_complete(self, result: Mapping[str, Any]) -> None: ...

    def on_handshake_rejected(self, version: Any) -> None: ...

    def on_list_changed(self) -> None: ...

    def on_target_changed(self, kind: str) -> None: ...

    def on_upstream_closed(self) -> None: ...

    def on_egress_denied(self) -> None: ...

    def keep_serving_without_upstream(self) -> bool: ...

    def on_blocked_message(self, message: JsonRpcMessage, decision: MethodPolicyDecision) -> None: ...


class StdioProtocolBridge:
    """Bidirectional MCP stdio bridge for protocol enforcement, ID translation, and framing."""

    def __init__(
        self,
        *,
        client_reader: StdioFrameReader,
        client_writer: StdioFrameWriter,
        upstream_reader: StdioFrameReader,
        upstream_writer: StdioFrameWriter,
        registry: RequestRegistry | None = None,
        stderr: TextIO | None = None,
        interceptor: BridgeInterceptor | None = None,
    ) -> None:
        self.client_reader = client_reader
        self.client_writer = client_writer
        self.upstream_reader = upstream_reader
        self.upstream_writer = upstream_writer
        self.registry = RequestRegistry() if registry is None else registry
        self._stderr = stderr
        self._interceptor = interceptor

        self.negotiated_protocol_version: str | None = None
        self.rejected_protocol_version: Any = None
        self.handshake_ok: bool = False
        self.handshake_rejected: bool = False
        self.upstream_closed: bool = False

        self._tasks: list[asyncio.Task[None]] = []
        self._deferred: set[asyncio.Task[None]] = set()
        self._closed = False

    async def send_internal_request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        purpose: str = "internal",
        timeout_ms: int = 8000,
    ) -> JsonRpcMessage:
        """Issue an internal JSON-RPC request upstream on a collision-free ID table."""
        upstream_id, future = self.registry.register_internal_request(purpose)
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": upstream_id,
            "method": method,
        }
        if params is not None:
            payload["params"] = params

        try:
            await self.upstream_writer.write_message(payload)
            return await asyncio.wait_for(future, timeout=timeout_ms / 1000.0)
        except BaseException:
            self.registry.drop_internal_request(upstream_id)
            if not future.done():
                future.cancel()
            raise

    async def _run_deferred(self, answer: Awaitable[None]) -> None:
        try:
            await answer
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # A deferred answer (e.g. to a client that already went away) must not
            # take the session down.
            write_diagnostic(f"Deferred interception failed: {exc!r}", stderr=self._stderr)

    async def forward_client_message(self, msg: JsonRpcMessage) -> None:
        """Forward a client request the interceptor approved later (SPEC-v0.2 §5).

        The same ID translation and failure handling the pump applies to a call it
        forwards immediately -- an approved tools/call must not bypass the registry."""
        if msg.kind is not MessageKind.REQUEST:
            await self.upstream_writer.write_message(msg.raw)
            return
        try:
            outbound, entry = self.registry.translate_client_request(msg)
        except InvalidJsonRpcError as exc:
            await self.client_writer.write_message(
                make_error_response(msg.id, exc.code, str(exc))
            )
            return
        try:
            await self.upstream_writer.write_message(outbound)
        except Exception as exc:
            self.registry.drop_client_request(entry.upstream_id)
            await self._write_failed(msg, entry.client_id, exc)

    async def _write_failed(self, message, client_id, error):
        if isinstance(error, NetworkPolicyDenied):
            payload = make_error_response(client_id, DrongoErrorCode.POLICY_DENIED, str(error))
            if message.method in GOVERNED_METHODS and self._interceptor is not None:
                payload = self._interceptor.on_client_response(client_id, payload)
        elif message.method in TARGET_METHODS and self._interceptor is not None:
            self._notify_upstream_closed()
            payload = self._interceptor.on_client_response(
                client_id, make_error_response(client_id, JSONRPC_INTERNAL_ERROR, "Upstream write failed"),
            )
        else:
            payload = make_error_response(client_id, JSONRPC_INTERNAL_ERROR, f"Failed writing to upstream: {error}")
        await self.client_writer.write_message(payload)

    def _notify_blocked(self, msg: JsonRpcMessage, decision: MethodPolicyDecision) -> None:
        if self._interceptor is not None:
            self._interceptor.on_blocked_message(msg, decision)

    def _notify_upstream_closed(self) -> None:
        if self.upstream_closed:
            return
        self.upstream_closed = True
        if self._interceptor is not None:
            self._interceptor.on_upstream_closed()

    async def _intercept(self, msg: JsonRpcMessage) -> bool:
        """Let the runtime classify a client message; True when the bridge must not forward."""
        if self._interceptor is None:
            return False
        try:
            outcome = self._interceptor.intercept_client_message(msg)
        except Exception:
            write_diagnostic(f"Interceptor failed for {msg.method!r}", stderr=self._stderr)
            if msg.kind is MessageKind.REQUEST:
                await self.client_writer.write_message(
                    make_error_response(
                        msg.id, JSONRPC_INTERNAL_ERROR, "Runtime interception failed"
                    )
                )
            return msg.kind is MessageKind.REQUEST
        if outcome is None:
            return False
        if inspect.isawaitable(outcome):
            task = asyncio.create_task(self._run_deferred(outcome), name="drongo-deferred")
            self._deferred.add(task)
            task.add_done_callback(self._deferred.discard)
        else:
            await self.client_writer.write_message(dict(outcome))
        return True

    async def _pump_client_to_upstream(self) -> None:
        while not self._closed:
            try:
                msg = await self.client_reader.read_message()
            except InvalidJsonRpcError as exc:
                write_diagnostic(f"Invalid client JSON-RPC frame: {exc}", stderr=self._stderr)
                await self.client_writer.write_message(
                    make_error_response(None, exc.code, str(exc))
                )
                continue
            except FrameTooLargeError as exc:
                write_diagnostic(f"Client frame rejected: {exc}", stderr=self._stderr)
                break

            if msg is None:
                break

            if msg.kind is MessageKind.RESPONSE:
                write_diagnostic(
                    "Unexpected JSON-RPC response from client dropped.",
                    stderr=self._stderr,
                )
                continue

            if self.handshake_rejected and msg.kind is MessageKind.REQUEST:
                if msg.method in GOVERNED_METHODS or msg.method == "tools/list":
                    await self.client_writer.write_message(
                        unsupported_protocol_version_error(
                            msg.id,
                            self.rejected_protocol_version,
                        )
                    )
                    continue

            decision = evaluate_method_policy(Direction.CLIENT_TO_SERVER, msg)

            if decision.action is MethodAction.DENY or (msg.method in TARGET_METHODS and self._interceptor is None):
                self._notify_blocked(msg, decision)
                write_diagnostic(
                    f"Blocked unauthorized client method '{msg.method}' ({DrongoErrorCode.METHOD_NOT_ALLOWED.value})",
                    stderr=self._stderr,
                )
                if msg.kind is MessageKind.REQUEST:
                    await self.client_writer.write_message(
                        method_not_allowed_error(msg.id, msg.method)
                    )
                continue

            if decision.action is MethodAction.DROP_AND_AUDIT:
                self._notify_blocked(msg, decision)
                write_diagnostic(
                    f"Dropped disallowed client notification '{msg.method}'",
                    stderr=self._stderr,
                )
                continue

            if decision.action is MethodAction.TRANSLATE_CANCELLED:
                translated = self.registry.translate_cancelled_notification(msg)
                if translated is not None:
                    await self.upstream_writer.write_message(translated)
                else:
                    write_diagnostic(
                        "Dropped notifications/cancelled with unknown or internal requestId.",
                        stderr=self._stderr,
                    )
                continue

            # Runtime decisions (tools/call gating, tools/list from the verified snapshot).
            if await self._intercept(msg):
                continue

            if msg.kind is MessageKind.REQUEST:
                try:
                    outbound, entry = self.registry.translate_client_request(msg)
                except InvalidJsonRpcError as exc:
                    await self.client_writer.write_message(
                        make_error_response(msg.id, exc.code, str(exc))
                    )
                    continue
                try:
                    await self.upstream_writer.write_message(outbound)
                except Exception as exc:
                    self.registry.drop_client_request(entry.upstream_id)
                    await self._write_failed(msg, entry.client_id, exc)
                continue

            # Allowed client notification
            try:
                await self.upstream_writer.write_message(msg.raw)
            except Exception as exc:
                # The upstream may already be gone while a drift-locked session keeps serving.
                write_diagnostic(
                    f"Failed forwarding client notification '{msg.method}': {exc}",
                    stderr=self._stderr,
                )

    async def _pump_upstream_to_client(self) -> None:
        while not self._closed:
            try:
                msg = await self.upstream_reader.read_message()
            except NetworkPolicyDenied as exc:
                if self._interceptor is not None:
                    self._interceptor.on_egress_denied()
                self.registry.cancel_all_internal(exc)
                for entry in self.registry.drain_client_requests():
                    await self.client_writer.write_message(
                        make_error_response(entry.client_id, DrongoErrorCode.POLICY_DENIED, str(exc))
                    )
                break
            except FrameTooLargeError as exc:
                write_diagnostic(f"Upstream frame rejected: {exc}", stderr=self._stderr)
                if exc.is_notification:
                    # 1 MB progress/message notification dropped safely without breaking session
                    continue
                break
            except InvalidJsonRpcError as exc:
                write_diagnostic(f"Invalid upstream JSON-RPC frame: {exc}", stderr=self._stderr)
                continue

            if msg is None:
                break

            if msg.kind is MessageKind.RESPONSE:
                origin, entry = self.registry.resolve_upstream_response(msg)
                if origin == "internal":
                    continue
                if origin == "client" and entry is not None:
                    if entry.method == "initialize" and "result" in msg.raw and isinstance(msg.result, dict):
                        try:
                            pruned = prune_initialize_result(msg.result)
                        except UnsupportedProtocolVersionError as exc:
                            self.handshake_ok = False
                            self.handshake_rejected = True
                            self.rejected_protocol_version = exc.version
                            write_diagnostic(
                                f"Rejected unsupported MCP protocolVersion={exc.version!r}",
                                stderr=self._stderr,
                            )
                            await self.client_writer.write_message(
                                unsupported_protocol_version_error(entry.client_id, exc.version)
                            )
                            if self._interceptor is not None:
                                self._interceptor.on_handshake_rejected(exc.version)
                            continue

                        self.negotiated_protocol_version = pruned["protocolVersion"]
                        self.handshake_ok = True
                        self.handshake_rejected = False
                        payload = self.registry.restore_client_response(
                            msg,
                            entry,
                            override_result=pruned,
                        )
                        await self.client_writer.write_message(payload)
                        if self._interceptor is not None:
                            # The complete advertised capabilities, before pruning.
                            self._interceptor.on_handshake_complete(msg.result)
                        continue

                    payload = self.registry.restore_client_response(msg, entry)
                    if entry.method in GOVERNED_METHODS and self._interceptor is not None:
                        # Ledger close-out and egress redaction; a hook failure is
                        # fail-closed -- the client gets an internal error instead of a
                        # response that might carry unmasked secrets (SPEC-v0.2 §7).
                        try:
                            payload = self._interceptor.on_client_response(entry.client_id, payload)
                        except Exception:
                            write_diagnostic(
                                "Governed response hook failed", stderr=self._stderr
                            )
                            payload = make_error_response(
                                entry.client_id, JSONRPC_INTERNAL_ERROR, "Response post-processing failed"
                            )
                    await self.client_writer.write_message(payload)
                    continue

                write_diagnostic(
                    f"Dropped unmatched upstream response id={msg.id!r}",
                    stderr=self._stderr,
                )
                continue

            decision = evaluate_method_policy(Direction.SERVER_TO_CLIENT, msg)

            if decision.action is MethodAction.DENY:
                self._notify_blocked(msg, decision)
                write_diagnostic(
                    f"Blocked reverse server request '{msg.method}' ({DrongoErrorCode.METHOD_NOT_ALLOWED.value})",
                    stderr=self._stderr,
                )
                await self.upstream_writer.write_message(
                    method_not_allowed_error(msg.id, msg.method)
                )
                continue

            if decision.action is MethodAction.ALLOW_NOTIFICATION_SANITIZED:
                await self.client_writer.write_message(msg.raw)
                continue

            if decision.action in {MethodAction.TRIGGER_REVERIFY, MethodAction.DROP_AND_AUDIT}:
                self._notify_blocked(msg, decision)
                write_diagnostic(
                    f"Intercepted server notification '{msg.method}' ({decision.action.value})",
                    stderr=self._stderr,
                )
                if (
                    decision.action is MethodAction.TRIGGER_REVERIFY
                    and self._interceptor is not None
                ):
                    # Synchronous: the runtime flips its state before anything else runs.
                    kind = TARGET_CHANGED.get(msg.method)
                    if kind is None:
                        self._interceptor.on_list_changed()
                    else:
                        self._interceptor.on_target_changed(kind)
                continue

    def start(self) -> None:
        """Start background pump tasks without blocking."""
        if self._tasks:
            return
        self._tasks = [
            asyncio.create_task(self._pump_client_to_upstream(), name="drongo-c2u"),
            asyncio.create_task(self._pump_upstream_to_client(), name="drongo-u2c"),
        ]

    @property
    def in_flight_internal_requests(self) -> int:
        """Internal (proxy-issued) requests awaiting an upstream response."""
        return self.registry.in_flight_internal_count

    @property
    def in_flight_deferred_answers(self) -> int:
        """Client answers still being computed (e.g. a tools/list awaiting verification)."""
        return len(self._deferred)

    async def wait_closed(self) -> None:
        """Run until the client side closes (or either side, when no interceptor is set)."""
        if not self._tasks:
            self.start()
        client_task, upstream_task = self._tasks
        try:
            await asyncio.wait({client_task, upstream_task}, return_when=asyncio.FIRST_COMPLETED)
            if upstream_task.done() and not client_task.done():
                self._notify_upstream_closed()
                keep_serving = (
                    self._interceptor is not None
                    and self._interceptor.keep_serving_without_upstream()
                )
                if keep_serving:
                    # e.g. DRIFT_LOCKED after a timed-out probe was reclaimed: keep
                    # answering the client locally until it closes.
                    await asyncio.wait({client_task})
            for task in self._tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            for task in self._tasks:
                self._raise_task_error(task)
        finally:
            await self.close()

    @staticmethod
    def _raise_task_error(task: asyncio.Task[None]) -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            raise exc

    async def run(self) -> None:
        self.start()
        await self.wait_closed()

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.registry.cancel_all_internal(ConnectionError("StdioProtocolBridge closed."))
        for task in (*self._tasks, *self._deferred):
            if not task.done():
                task.cancel()
        pending = [*self._tasks, *self._deferred]
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._tasks = []
        self._deferred.clear()
