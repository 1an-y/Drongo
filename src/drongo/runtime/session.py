"""RuntimeSession: FSM-gated interception of client messages and serialized integrity
verification (SPEC-v0.1.1 section 5.4).

No I/O of its own: the CLI injects `request_upstream` (registry-translated internal
requests), `reclaim_upstream` (process-group reclamation) and `send_to_client`, so
neither transport nor process is ever imported here (dependency DAG). The same object
serves the live proxy (as the bridge's interceptor) and the no-upstream stub modes.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from hashlib import sha256
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from drongo import __version__
from drongo.integrity import (
    LayerDrift,
    LockEntry,
    build_l4_capabilities,
    collect_all_tools,
    diff_capabilities,
    jcs_sha256,
    snapshot_tools,
)
from drongo.policy import (
    DecisionAction,
    EffectivePolicy,
    PolicyDecision,
    evaluate_call,
    evaluate_effective,
)
from drongo.policy.engine import evaluate_target
from drongo.policy.discovery import DEFINITIONS, DESCRIBE, visible_discovery_tools
from drongo.policy.parameters import lexical_path
from drongo.config.redaction import RedactionRule
from drongo.protocol import (
    JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS,
    SUPPORTED_PROTOCOL_VERSIONS,
    Direction,
    DrongoErrorCode,
    JsonRpcMessage,
    MessageKind,
    MethodAction,
    MethodPolicyDecision,
    approval_error,
    evaluate_method_policy,
    execution_unknown_error,
    is_supported_protocol_version,
    make_error_response,
    method_not_allowed_error,
)
from drongo.protocol.policy_matrix import GOVERNED_METHODS, TARGET_METHODS
from drongo.runtime.egress import mask_response, redact_secret_values
from drongo.runtime.launch import LaunchMode
from drongo.runtime.state import NOT_READY_STATES, RuntimeState, ServerRuntimeState
from drongo.storage.sqlite_state import target_ledger_kind
from drongo.storage import (
    OUTCOME_ALLOWED,
    OUTCOME_DENIED,
    OUTCOME_INFO,
    ApprovalLedger,
    ApprovalRaceLostError,
    AuditSink,
    EmergencyFrozenError,
    SQLiteWALStateStore,
    StateStore,
    StateTransition,
    VerificationRecord,
    redact,
    register_secret_values,
    scrub_text,
    utc_now_iso,
)

#: Transport capability injected by the CLI: (method, params, timeout_ms) -> JSON-RPC result.
RequestUpstream = Callable[..., Awaitable[Mapping[str, Any]]]
SendToClient = Callable[[Mapping[str, Any]], Awaitable[None]]
ReclaimUpstream = Callable[[], Awaitable[None]]
#: Forward a client request whose approval was granted (ID translation included).
ForwardClient = Callable[[JsonRpcMessage], Awaitable[None]]

LIST_CHANGED_MODES: frozenset[str] = frozenset({"strict", "reverify"})
_DID_NOT_SETTLE = "verification did not settle cleanly"

#: The approval waiter polls the ledger at this cadence (SPEC-v0.2 §5.4).
APPROVAL_POLL_INTERVAL_S = 0.25
#: `args_preview_redacted` cap and the marker a truncation ends with (SPEC-v0.2 §5.9).
APPROVAL_PREVIEW_LIMIT = 512
APPROVAL_TRUNCATION_SUFFIX = "…[truncated]"

# Constant public error texts: they never reveal why a tool is unavailable beyond its code.
_PUBLIC_MESSAGES: dict[DrongoErrorCode, str] = {
    DrongoErrorCode.POLICY_DENIED: "Tool invocation denied by effective policy",
    DrongoErrorCode.UNKNOWN_TOOL: "Tool not found in locked manifest",
    DrongoErrorCode.LOCK_MISSING: "Missing drongo.lock entry for target server",
    DrongoErrorCode.APPROVAL_DENIED: "Tool invocation was not approved",
    DrongoErrorCode.EXECUTION_STATE_UNKNOWN: "An identical earlier call has an unresolved outcome",
    DrongoErrorCode.LOCK_DRIFT: "Integrity lock drift detected",
    DrongoErrorCode.SERVER_NOT_READY: "Server runtime is not ready",
    DrongoErrorCode.UPSTREAM_TIMEOUT: "Integrity verification timed out",
}


def _iso_moment(moment: datetime) -> str:
    """UTC ISO-8601 with microseconds, the ledger's timestamp format."""
    return moment.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _args_preview(arguments: Mapping[str, Any]) -> str:
    """The human-readable approval preview: keys and harmless values kept, sensitive keys
    and known secret values masked, hard-capped at 512 characters (SPEC-v0.2 §5.9)."""
    masked = redact(dict(arguments))
    text = scrub_text(json.dumps(masked, ensure_ascii=True, sort_keys=True))
    if len(text) <= APPROVAL_PREVIEW_LIMIT:
        return text
    keep = APPROVAL_PREVIEW_LIMIT - len(APPROVAL_TRUNCATION_SUFFIX)
    return text[:keep] + APPROVAL_TRUNCATION_SUFFIX


class VerificationError(Exception):
    """Integrity verification could not reach a passing state."""


class UpstreamRequestError(VerificationError):
    """The upstream answered an internal verification request with an error or invalid data."""


class VerificationDrift(VerificationError):
    """The live L3/L4 snapshot differs from drongo.lock."""

    def __init__(self, drifts: Sequence[LayerDrift]) -> None:
        super().__init__("; ".join(drift.detail for drift in drifts))
        self.drifts = tuple(drifts)


class VerificationTimeout(VerificationError):
    """A verification pass used up its total probe_timeout_ms budget."""

    def __init__(self, timeout_ms: int) -> None:
        super().__init__(f"integrity verification exceeded its total budget of {timeout_ms} ms")
        self.timeout_ms = timeout_ms


def stub_initialize_response(request_id: int | str | None, params: Any) -> dict[str, Any]:
    """Local `initialize` answer of a stub: echo the requested version when whitelisted."""
    requested = params.get("protocolVersion") if isinstance(params, dict) else None
    version = (
        requested if is_supported_protocol_version(requested) else SUPPORTED_PROTOCOL_VERSIONS[-1]
    )
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "protocolVersion": version,
            "capabilities": {},
            "serverInfo": {"name": "drongo-stub", "version": __version__},
        },
    }


def _consume_exception(future: asyncio.Future[None]) -> None:
    # A failed verification that nobody awaited must not surface as "never retrieved".
    if not future.cancelled():
        future.exception()


@dataclass(slots=True)
class _Verification:
    """One serialized verification run; it may perform several (dirty) passes."""

    trigger: str
    future: asyncio.Future[None]
    task: asyncio.Task[None] | None = None
    passes: int = 0


class RuntimeSession:
    """Guards one upstream session with ServerRuntimeState and the integrity lock."""

    def __init__(
        self,
        *,
        server_name: str,
        effective_policy: EffectivePolicy,
        launch_mode: LaunchMode,
        lock_entry: LockEntry | None,
        discovery_mode: str = "eager",
        on_list_changed: str,
        probe_timeout_ms: int,
        audit: AuditSink,
        store: StateStore,
        approval_timeout_ms: int = 60000,
        workspace: str = "",
        drift_details: Sequence[str] = (),
        send_to_client: SendToClient | None = None,
        redaction_rules: Callable[[], tuple[RedactionRule, ...]] = tuple,
    ) -> None:
        if on_list_changed not in LIST_CHANGED_MODES:
            raise ValueError(
                f"defaults.on_list_changed must be one of {sorted(LIST_CHANGED_MODES)}."
            )
        self.server_name = server_name
        self.launch_mode = launch_mode
        self._progressive = discovery_mode == "progressive"
        self._effective_policy = effective_policy
        self._workspace = workspace
        self._lock_entry = lock_entry
        self._list_changed_mode = on_list_changed
        self._probe_timeout_ms = probe_timeout_ms
        self._approval_timeout_ms = approval_timeout_ms
        self._audit_sink = audit
        self._store = store
        self._send = send_to_client
        # v0.3 daemon mode (SPEC-v0.3 §4.4): the wrap reports its own drift lock so
        # drongod can fan the lock out to every other session on the pooled instance.
        self._on_drift_locked: Callable[[], None] | None = None
        self._pending_pool_drift: str | None = None
        self._forward_client: ForwardClient | None = None
        self._secrets: dict[str, str] = {}
        self._redaction_rules = redaction_rules
        self._generation = 0
        #: client_id -> (exec_id, tool_name) for calls this session has dispatched and
        #: whose upstream response has not closed the ledger record yet (SPEC-v0.2 §6.2).
        self._inflight: dict[Any, tuple[str, str]] = {}
        self._request_upstream: RequestUpstream | None = None
        self._reclaim_upstream: ReclaimUpstream | None = None
        self._verification: _Verification | None = None
        self._handler_error: str | None = None
        self._verified_tools: list[dict[str, Any]] = []
        self._handshake: dict[str, Any] | None = None
        self._handshake_waiter: asyncio.Future[dict[str, Any]] | None = None
        self._handshake_rejected = False
        self._probes_in_flight = 0
        self._closed = False

        drift_locked = launch_mode is LaunchMode.DRIFT_LOCKED_STUB
        drift_reason = ("pre-launch drift: " + "; ".join(drift_details)) if drift_locked else None
        # A drift-locked stub is locked before anything is started; the upstream stays at zero.
        self._state = ServerRuntimeState(
            state=RuntimeState.DRIFT_LOCKED if drift_locked else RuntimeState.STARTING,
            drift_reason=drift_reason,
        )
        session = store.open_session(
            server_name,
            profile=effective_policy.user_profile.name,
            mode=launch_mode.value,
        )
        self._session_id = session.session_id
        if drift_locked:
            self._store.record_transition(
                self._session_id,
                StateTransition(
                    from_state=RuntimeState.STARTING.value,
                    to_state=RuntimeState.DRIFT_LOCKED.value,
                    reason=drift_reason or "",
                    at=utc_now_iso(),
                ),
                integrity_verified=False,
            )
            self._audit(
                "LOCK_DRIFT",
                outcome=OUTCOME_DENIED,
                code=int(DrongoErrorCode.LOCK_DRIFT),
                reason=drift_reason or "",
            )
        elif launch_mode is LaunchMode.LOCK_MISSING_STUB:
            self._audit(
                "LOCK_MISSING",
                outcome=OUTCOME_DENIED,
                code=int(DrongoErrorCode.LOCK_MISSING),
                reason="drongo.lock has no entry for this server",
            )

    # -- inspection ----------------------------------------------------------

    @property
    def runtime(self) -> ServerRuntimeState:
        """The authoritative FSM state object."""
        return self._state

    @property
    def state(self) -> RuntimeState:
        return self._state.state

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def verified_tool_names(self) -> list[str]:
        """Tool names of the last passing verification, sorted by name."""
        return [str(tool["name"]) for tool in self._verified_tools]

    @property
    def active_verifications(self) -> int:
        """1 while a verification run is alive; serial re-verification keeps this at <= 1."""
        verification = self._verification
        return int(
            verification is not None
            and verification.task is not None
            and not verification.task.done()
        )

    @property
    def probes_in_flight(self) -> int:
        """Internal tools/list requests currently awaiting an upstream answer."""
        return self._probes_in_flight

    # -- wiring (CLI) ----------------------------------------------------------

    def attach(
        self,
        *,
        send_to_client: SendToClient | None,
        request_upstream: RequestUpstream | None = None,
        reclaim_upstream: ReclaimUpstream | None = None,
        forward_client: ForwardClient | None = None,
    ) -> None:
        """Inject the transport and process capabilities owned by the CLI."""
        self._send = send_to_client
        self._request_upstream = request_upstream
        self._reclaim_upstream = reclaim_upstream
        self._forward_client = forward_client

    def set_secrets(self, secrets: Mapping[str, str]) -> None:
        """Hold this upstream's resolved secret values in memory only, and register them
        so they are masked in previews and audit text (SPEC-v0.2 §5.2, §7)."""
        self._secrets = dict(secrets)
        register_secret_values(self._secrets.values())

    # -- bridge interceptor hooks (synchronous at message-arrival time) ------

    def intercept_client_message(
        self, message: JsonRpcMessage
    ) -> Mapping[str, Any] | Awaitable[None] | None:
        """Classify a client message *now*.

        Returns a response payload to send back, a coroutine that answers later (a
        tools/list waiting for verification), or None to let the bridge forward it.
        """
        if message.kind is MessageKind.REQUEST:
            if message.method in GOVERNED_METHODS:
                return self._classify_tools_call(message)
            if message.method == "tools/list":
                return self._classify_tools_list(message)
            return None
        if (
            message.kind is MessageKind.NOTIFICATION
            and message.method == "notifications/initialized"
        ):
            self._on_initialized()
        return None

    def on_handshake_complete(self, result: Mapping[str, Any]) -> None:
        """The initialize response reached the client; remember what the server advertised."""
        self._handshake = dict(result)
        waiter = self._handshake_waiter
        if waiter is not None and not waiter.done():
            waiter.set_result(self._handshake)

    def on_handshake_rejected(self, version: Any) -> None:
        """The negotiated protocol version is outside the whitelist; never become READY."""
        self._handshake_rejected = True
        self._audit(
            "PROTOCOL_REJECTED",
            outcome=OUTCOME_DENIED,
            code=int(DrongoErrorCode.UNSUPPORTED_PROTOCOL_VERSION),
            version=version,
        )

    def on_list_changed(self) -> None:
        """notifications/tools/list_changed: switch state atomically before any probe."""
        state = self._state.state
        if state is RuntimeState.READY:
            if self._list_changed_mode == "strict":
                self._audit("LIST_CHANGED", action="drift_locked", mode="strict")
                self._lock_down(
                    "tools/list changed in strict mode", details={"trigger": "list_changed"}
                )
                return
            self._transition(RuntimeState.REVERIFYING, "tools/list changed")
            self._cancel_approvals("reverify")
            self._audit("LIST_CHANGED", action="reverify", mode="reverify")
            self._begin_verification("list_changed")
        elif self._state.is_verifying:
            # Never a concurrent probe: just mark the running verification dirty.
            if isinstance(self._store, ApprovalLedger):
                self._store.invalidate_server_leases(self.server_name)
            self._state.reverify_dirty = True
            self._audit("LIST_CHANGED", action="dirty", mode=self._list_changed_mode)
        else:
            self._audit("LIST_CHANGED", action="ignored", mode=self._list_changed_mode)

    def on_target_changed(self, kind: str, *, invalidate: bool = True) -> None:
        if invalidate and isinstance(self._store, SQLiteWALStateStore):
            self._store.invalidate_target_leases(self.server_name, kind)
        self._audit("TARGET_LIST_CHANGED", kind=kind)

    def configure_target_safety(self, *, sensitive_paths: tuple[str, ...], workspace_valid,
                                resource_limited: bool = False) -> None:
        self._target_paths = sensitive_paths
        self._target_workspace_valid = workspace_valid
        self._resource_limited = resource_limited

    def _target_scrub(self, value: Any) -> Any:
        paths = {f"PATH_{i}": path for i, path in enumerate(getattr(self, "_target_paths", ()))}
        cleaned, _ = redact_secret_values(value, {**self._secrets, **paths}, redact_keys=True)
        return redact(cleaned, scrub_keys=True)

    def on_egress_denied(self) -> None:
        if isinstance(self._store, SQLiteWALStateStore):
            self._store.mark_session_targets_unknown(self._session_id, all_dispatched=True)

    def on_upstream_closed(self) -> None:
        """The upstream stream ended (exit, EOF, or reclamation)."""
        if isinstance(self._store, SQLiteWALStateStore):
            self._store.mark_session_targets_unknown(
                self._session_id, all_dispatched=getattr(self, "_resource_limited", False),
            )
        self._audit("UPSTREAM_CLOSED")

    def keep_serving_without_upstream(self) -> bool:
        """A drift-locked session keeps answering -32002 locally until the client closes."""
        return self._state.state is RuntimeState.DRIFT_LOCKED

    def on_blocked_message(self, message: JsonRpcMessage, decision: MethodPolicyDecision) -> None:
        """Audit a message the method policy matrix denied or dropped."""
        code = (
            decision.error_code
            if decision.error_code is not None
            else int(DrongoErrorCode.METHOD_NOT_ALLOWED)
        )
        self._audit(
            "METHOD_BLOCKED",
            outcome=OUTCOME_DENIED,
            code=code,
            direction=decision.direction.value,
            method=message.method,
            action=decision.action.value,
        )

    # -- stub modes (no upstream exists) --------------------------------------

    def respond(self, message: JsonRpcMessage) -> Mapping[str, Any] | Awaitable[None] | None:
        """Answer a client message entirely locally: initialize/ping plus the FSM rules."""
        if message.kind is MessageKind.REQUEST and message.method == "initialize":
            return stub_initialize_response(message.id, message.params)
        if message.kind is MessageKind.REQUEST and message.method == "ping":
            return {"jsonrpc": "2.0", "id": message.id, "result": {}}

        decision = evaluate_method_policy(Direction.CLIENT_TO_SERVER, message)
        if decision.action in {MethodAction.DENY, MethodAction.DROP_AND_AUDIT}:
            self.on_blocked_message(message, decision)
            if message.kind is MessageKind.REQUEST:
                return method_not_allowed_error(message.id, message.method)
            return None
        if decision.action is MethodAction.TRANSLATE_CANCELLED:
            return None  # nothing is in flight towards an upstream
        return self.intercept_client_message(message)

    # -- classification -------------------------------------------------------

    @staticmethod
    def _tool_name(message: JsonRpcMessage) -> str:
        params = message.params
        name = params.get("name") if isinstance(params, dict) else None
        return name if isinstance(name, str) else ""

    def _audit(self, event: str, *, outcome: str = OUTCOME_INFO, **fields: Any) -> None:
        self._audit_sink.record(
            event,
            outcome=outcome,
            server=self.server_name,
            session=self._session_id,
            state=self._state.state.value,
            **fields,
        )

    def _denied(
        self,
        request_id: int | str | None,
        method: str | None,
        event: str,
        error_code: DrongoErrorCode,
        reason: str,
        **fields: Any,
    ) -> dict[str, Any]:
        self._audit(
            event, outcome=OUTCOME_DENIED, code=int(error_code), method=method, reason=reason, **fields
        )
        return make_error_response(request_id, error_code, _PUBLIC_MESSAGES[error_code])

    def _policy_denied(
        self, message: JsonRpcMessage, tool_name: str, decision: PolicyDecision
    ) -> dict[str, Any]:
        return self._denied(
            message.id,
            message.method,
            "POLICY_DENIED",
            DrongoErrorCode.POLICY_DENIED,
            decision.reason.value,
            tool=tool_name,
            matched_rule=decision.matched_rule,
        )

    def _classify_tools_call(
        self, message: JsonRpcMessage
    ) -> dict[str, Any] | Awaitable[None] | None:
        kind = TARGET_METHODS.get(message.method)
        tool_name = f"{kind}:unclassified" if kind else self._tool_name(message)
        if kind is None and target_ledger_kind(tool_name) is not None:
            return self._denied(message.id, message.method, "POLICY_DENIED", DrongoErrorCode.POLICY_DENIED,
                                "reserved target namespace")

        if self.launch_mode is LaunchMode.LOCK_MISSING_STUB:
            return self._denied(
                message.id, message.method, "LOCK_MISSING", DrongoErrorCode.LOCK_MISSING,
                "drongo.lock has no entry for this server", tool=tool_name,
            )
        if self.launch_mode is LaunchMode.DISABLED_STUB:
            # Zero-tool stub. Denied unconditionally: there is no upstream to forward to,
            # so this must not depend on the policy object the caller happened to pass.
            return self._denied(
                message.id, message.method, "POLICY_DENIED", DrongoErrorCode.POLICY_DENIED,
                "server_not_in_effective_set", tool=tool_name,
            )

        state = self._state.state
        if state in NOT_READY_STATES:
            return self._denied(
                message.id, message.method, "SERVER_NOT_READY", DrongoErrorCode.SERVER_NOT_READY,
                f"runtime state is {state.value}", tool=tool_name,
            )
        if state is RuntimeState.DRIFT_LOCKED:
            return self._denied(
                message.id, message.method, "LOCK_DRIFT", DrongoErrorCode.LOCK_DRIFT,
                self._state.drift_reason or "session is drift locked", tool=tool_name,
            )
        if state is not RuntimeState.READY:
            return make_error_response(
                message.id, JSONRPC_INTERNAL_ERROR, "runtime session is closed"
            )

        if kind:
            if message.id in self._inflight:
                return make_error_response(message.id, JSONRPC_INVALID_PARAMS, "Duplicate in-flight request ID")
            if not self._target_workspace_is_current():
                return self._denied(message.id, message.method, "LOCK_DRIFT", DrongoErrorCode.LOCK_DRIFT,
                                    "workspace binding changed", tool=tool_name)
            action, target, rules = evaluate_target(
                self._effective_policy, message.method, self.server_name, message.params, self._workspace,
            )
            if target is not None:
                tool_name = f"{kind}:{jcs_sha256(target).removeprefix('sha256:')}"
            params = message.params
            allowed = {"uri", "_meta"} if kind == "resource" else {"name", "arguments", "_meta"}
            if (action is DecisionAction.DENY or not isinstance(params, dict)
                or params.keys() - allowed or self._target_scrub(params) != params
                or not isinstance(self._store, SQLiteWALStateStore) or self._lock_entry is None):
                return self._denied(message.id, message.method, "POLICY_DENIED", DrongoErrorCode.POLICY_DENIED,
                                    "target denied", tool=tool_name)
            arguments = {"uri": target} if kind == "resource" else {"arguments": params.get("arguments", {})}
            contract = jcs_sha256([self._lock_entry.l1_launch_hash, [asdict(rule) for rule in rules]])
            return self._dispatch_call(message, tool_name, action, governed=True,
                                       target_contract=contract, target_arguments=arguments)

        local = self._progressive and tool_name in DEFINITIONS
        decision, governed, failures = evaluate_call(
            self._effective_policy,
            "drongo" if local else self.server_name,
            tool_name,
            self._tool_arguments(message),
            self._workspace,
            virtual=local,
        )
        for name in failures:
            self._audit("PARAM_RULE_MATCHED", tool=tool_name, matched_rule=name)

        if decision.action is DecisionAction.DENY:
            return self._policy_denied(message, tool_name, decision)
        if not local and (self._lock_entry is None or tool_name not in self._lock_entry.l3_tools):
            return self._denied(
                message.id, message.method, "UNKNOWN_TOOL", DrongoErrorCode.UNKNOWN_TOOL,
                "tool is not in the locked L3 manifest", tool=tool_name,
            )

        if isinstance(self._store, SQLiteWALStateStore) and self._store.is_frozen():
            arguments = self._tool_arguments(message)
            if arguments is not None:
                try:
                    args_hash = jcs_sha256(arguments)
                except (ValueError, TypeError):
                    return self._invalid_arguments(message, "cannot be canonicalized")
                blockers = self._store.unknown_blockers(self.server_name, tool_name, args_hash)
                if blockers:
                    return self._execution_unknown(message, tool_name, blockers[0]["exec_id"])
            return self._frozen_response(message, tool_name)

        if local:
            if decision.action is DecisionAction.REQUIRE_APPROVAL:
                ledger = self._store if isinstance(self._store, ApprovalLedger) else None
                return self._approval_flow(message, tool_name, ledger, governed=governed)
            self._audit(
                "TOOL_CALL_ALLOWED", outcome=OUTCOME_ALLOWED, method=message.method, tool=tool_name
            )
            return self.redact_outbound(self._discovery_response(message, tool_name))

        return self._dispatch_call(message, tool_name, decision.action, governed=governed)

    def _target_workspace_is_current(self) -> bool:
        check = getattr(self, "_target_workspace_valid", None)
        if check is None or check():
            return True
        self._enter_drift_locked("target workspace binding changed")
        return False

    def _dispatch_call(self, message, tool_name, action, *, governed,
                       target_contract=None, target_arguments=None):
        ledger = self._store if isinstance(self._store, ApprovalLedger) else None
        needs_approval = action is DecisionAction.REQUIRE_APPROVAL
        if needs_approval and ledger is None:
            return self._approval_flow(message, tool_name, ledger, governed=governed, target_contract=target_contract, target_arguments=target_arguments)

        lease_id = None
        if ledger is not None:
            # ALLOW flow: the pre-dispatch transaction goes first -- only a committed
            # DISPATCHED record lets the frame reach the upstream (SPEC-v0.2 §6.1).
            arguments = target_arguments if target_contract is not None else self._tool_arguments(message)
            if arguments is None:
                return self._invalid_arguments(message)
            try:
                args_jcs_sha256 = jcs_sha256(arguments)
            except Exception:
                return self._invalid_arguments(message, "cannot be canonicalized")
            lease_binding = {}
            if needs_approval:
                lease_binding = {
                    "l3_tool_hash": target_contract or self._lock_entry.l3_tools[tool_name],
                    "path_hashes": self._lease_path_hashes(arguments),
                }
                lease_id = ledger.find_lease(
                    session_id=self._session_id, server_name=self.server_name,
                    tool_name=tool_name, **lease_binding,
                )
                if lease_id is None:
                    return self._approval_flow(message, tool_name, ledger, governed=governed, target_contract=target_contract, target_arguments=target_arguments)
            try:
                exec_id, blocked_by = ledger.dispatch_execution(
                    session_id=self._session_id,
                    server_name=self.server_name,
                    tool_name=tool_name,
                    args_jcs_sha256=args_jcs_sha256,
                    lease_id=lease_id,
                    **lease_binding,
                )
            except EmergencyFrozenError:
                return self._frozen_response(message, tool_name)
            except ApprovalRaceLostError:
                if lease_id is None:
                    raise
                return self._approval_flow(message, tool_name, ledger, governed=governed, target_contract=target_contract, target_arguments=target_arguments)
            if blocked_by is not None:
                return self._execution_unknown(message, tool_name, blocked_by)
            self._inflight[message.id] = (exec_id, tool_name)

        fields = {} if lease_id is None else {"lease_id": lease_id}
        self._audit("TARGET_CALL_ALLOWED" if target_contract else "TOOL_CALL_ALLOWED", outcome=OUTCOME_ALLOWED, method=message.method,
                    tool=tool_name, **fields)
        return None  # forward through the bridge (ID translation)

    def _frozen_response(self, message: JsonRpcMessage, tool_name: str) -> dict[str, Any]:
        self._audit(
            "EMERGENCY_BLOCKED", outcome=OUTCOME_DENIED, method=message.method,
            tool=tool_name, code=int(DrongoErrorCode.POLICY_DENIED),
        )
        return make_error_response(message.id, DrongoErrorCode.POLICY_DENIED, "Drongo is frozen")

    def _discovery_response(self, message: JsonRpcMessage, name: str) -> dict[str, Any]:
        args = self._tool_arguments(message)
        if args is None:
            return self._invalid_arguments(message)
        visible = {
            tool["name"]: tool for tool in self._verified_tools
            if evaluate_effective(self._effective_policy, self.server_name, tool["name"]).action
            is not DecisionAction.DENY
        }
        if name == DESCRIBE:
            wanted = args.get("name")
            if set(args) != {"name"} or not isinstance(wanted, str) or not wanted:
                return make_error_response(message.id, JSONRPC_INVALID_PARAMS, "Expected a tool name")
            if wanted not in visible:
                return self._denied(
                    message.id, message.method, "UNKNOWN_TOOL", DrongoErrorCode.UNKNOWN_TOOL,
                    "tool is absent from the visible manifest",
                )
            result = visible[wanted]
        else:
            query, limit = args.get("query"), args.get("limit", 10)
            if (set(args) - {"query", "limit"} or not isinstance(query, str)
                    or type(limit) is not int or not 1 <= limit <= 100):
                return make_error_response(message.id, JSONRPC_INVALID_PARAMS, "Expected query and optional limit (1–100)")
            needle = query.casefold()
            matches = []
            for tool_name in sorted(visible):
                description = visible[tool_name].get("description", "")
                if not isinstance(description, str):
                    description = ""
                if needle in tool_name.casefold() or needle in description.casefold():
                    matches.append({"name": tool_name, "description": description})
                    if len(matches) == limit:
                        break
            result = {"tools": matches}
        return {
            "jsonrpc": "2.0",
            "id": message.id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                "structuredContent": result,
            },
        }

    def _approval_tool_hash(self, name: str) -> str | None:
        if self._progressive and name in DEFINITIONS:
            return jcs_sha256(DEFINITIONS[name])
        return self._lock_entry.l3_tools.get(name) if self._lock_entry else None

    @staticmethod
    def _tool_arguments(message: JsonRpcMessage) -> dict[str, Any] | None:
        """The call's arguments as a JSON object; `{}` when absent, None when malformed."""
        params = message.params if isinstance(message.params, dict) else {}
        arguments = params.get("arguments", {})
        if arguments is None:
            return {}
        return arguments if isinstance(arguments, dict) else None

    def _invalid_arguments(self, message: JsonRpcMessage, why: str = "") -> dict[str, Any]:
        detail = "tools/call arguments must be a JSON object"
        if why:
            detail = f"tools/call arguments {why}"
        return make_error_response(message.id, JSONRPC_INVALID_PARAMS, detail)

    def _lease_path_hashes(self, arguments: dict[str, Any]) -> tuple[str, ...]:
        path = arguments.get("path")
        if not isinstance(path, str) or len(path) > 4096:
            return ()
        parts = lexical_path(path, self._workspace)
        if parts is None:
            return ()
        digest = sha256(b"drongo-lease-path-v1\x00")
        hashes = [digest.hexdigest()]
        try:
            for part in parts:
                digest.update(b"/" + part.encode("utf-8"))
                hashes.append(digest.hexdigest())
        except UnicodeError:
            return ()
        return tuple(hashes)

    def _execution_unknown(
        self, message: JsonRpcMessage, tool_name: str, blocked_by: str,
        *, approval_id: str | None = None
    ) -> dict[str, Any]:
        """-32010: an identical earlier call has an unresolved outcome (SPEC-v0.2 §6.4)."""
        self._audit(
            "EXECUTION_UNKNOWN_BLOCKED",
            outcome=OUTCOME_DENIED,
            tool=tool_name,
            blocked_by=blocked_by,
            method=message.method,
            code=-32010,
            **({"approval_id": approval_id} if approval_id is not None else {}),
        )
        return execution_unknown_error(message.id, exec_id=blocked_by)

    def _approval_flow(
        self, message: JsonRpcMessage, tool_name: str, ledger: ApprovalLedger | None,
        *, governed: bool, target_contract=None, target_arguments=None
    ) -> Awaitable[None]:
        """The deferred one-shot approval (SPEC-v0.2 §5): create the binding, wait for a
        CAS decision or the watchdog, recheck the world, consume, dispatch, forward."""
        if ledger is None:
            return self._answer_locally(
                message,
                make_error_response(
                    message.id, JSONRPC_INTERNAL_ERROR, "no approval ledger is available"
                ),
            )
        return self._run_approval_flow(ledger, message, tool_name, governed=governed,
                                       target_contract=target_contract, target_arguments=target_arguments)

    async def _answer_locally(self, message: JsonRpcMessage, payload: Mapping[str, Any]) -> None:
        if self._send is not None:
            await self._send(payload)

    async def _run_approval_flow(
        self, ledger: ApprovalLedger, message: JsonRpcMessage, tool_name: str,
        *, governed: bool, target_contract=None, target_arguments=None
    ) -> None:
        if target_contract is not None and message.id in self._inflight:
            await self._answer_locally(message, make_error_response(
                message.id, JSONRPC_INVALID_PARAMS, "Duplicate in-flight request ID",
            ))
            return
        arguments = target_arguments if target_contract is not None else self._tool_arguments(message)
        if arguments is None:
            await self._answer_locally(message, self._invalid_arguments(message))
            return
        try:
            args_jcs_sha256 = jcs_sha256(arguments)
        except Exception:
            await self._answer_locally(message, self._invalid_arguments(message, "cannot be canonicalized"))
            return

        local = self._progressive and tool_name in DEFINITIONS
        # First UNKNOWN gate: never bother a human with a call that is blocked anyway
        # (SPEC-v0.2 §5.1 step 4; the second gate is the dispatch transaction itself).
        blockers = ledger.unknown_blockers(self.server_name, tool_name, args_jcs_sha256)
        if blockers:
            await self._answer_locally(
                message, self._execution_unknown(message, tool_name, blockers[0]["exec_id"])
            )
            return

        approval_id = uuid.uuid4().hex
        exec_id = uuid.uuid4().hex
        created_at = _iso_moment(datetime.now(UTC))
        expires_at = _iso_moment(
            datetime.now(UTC) + timedelta(milliseconds=self._approval_timeout_ms)
        )
        started = time.monotonic()
        deadline = started + self._approval_timeout_ms / 1000.0
        generation = self._generation
        l3_tool_hash = target_contract or self._approval_tool_hash(tool_name)
        path_hashes = () if local else self._lease_path_hashes(arguments)

        try:
            ledger.record_approval(
                approval_id,
                session_id=self._session_id,
                server_name=self.server_name,
                tool_name=tool_name,
                l3_tool_hash=l3_tool_hash or "",
                args_jcs_sha256=args_jcs_sha256,
                args_preview_redacted="[REDACTED]" if governed else _args_preview(arguments),
                created_at=created_at,
                expires_at=expires_at,
                exec_id=exec_id,
                lease_eligible=not local,
                path_prefix_hash=path_hashes[-1] if path_hashes else None,
            )
        except EmergencyFrozenError:
            await self._answer_locally(message, self._frozen_response(message, tool_name))
            return
        self._audit(
            "APPROVAL_CREATED",
            approval_id=approval_id,
            tool=tool_name,
            decision="require_approval",
            l3_tool_hash=l3_tool_hash,
            args_jcs_sha256=args_jcs_sha256,
        )

        while True:
            record = ledger.get_approval(approval_id)
            status = record["status"] if record is not None else "PENDING"
            if status in {"APPROVED", "DENIED", "EXPIRED", "CANCELLED"}:
                self._audit_approval_wait(tool_name, status, started)
            if status == "APPROVED":
                break
            if status in {"DENIED", "EXPIRED", "CANCELLED"}:
                await self._refuse(ledger, message, tool_name, approval_id, exec_id, record)
                return
            if time.monotonic() >= deadline:
                # Watchdog: the atomic default-deny. Losing the CAS means a human (or the
                # approval CLI's own sweep) decided first; the next pass reads the winner.
                if ledger.decide_approval(
                    approval_id,
                    status="EXPIRED",
                    decided_by="watchdog",
                    decision_reason="watchdog_timeout",
                ):
                    self._audit_approval_wait(tool_name, "EXPIRED", started)
                    await self._refuse(
                        ledger, message, tool_name, approval_id, exec_id,
                        {"status": "EXPIRED", "decision_reason": "watchdog_timeout"},
                    )
                    return
                continue
            await asyncio.sleep(min(APPROVAL_POLL_INTERVAL_S, max(deadline - time.monotonic(), 0.005)))

        # Approved: the world must still be the one the approval was bound to.
        if (
            self._state.state is not RuntimeState.READY
            or self._generation != generation
            or (target_contract is None and self._approval_tool_hash(tool_name) != l3_tool_hash)
            or (target_contract is not None and (message.id in self._inflight or not self._target_workspace_is_current()))
        ):
            ledger.decide_approval(
                approval_id,
                status="CANCELLED",
                decided_by="runtime",
                decision_reason="verification_changed",
            )
            await self._fail_preparation(ledger, exec_id, tool_name, approval_id, "verification_changed")
            await self._answer_locally(
                message,
                self._denied(
                    message.id, message.method, "SERVER_NOT_READY",
                    DrongoErrorCode.SERVER_NOT_READY,
                    "the verified tool definition changed while the approval was pending",
                    tool=tool_name,
                ),
            )
            return

        # Second UNKNOWN gate + DISPATCHED + CONSUME, one transaction; only a commit
        # lets the frame reach the upstream (SPEC-v0.2 §6.1).
        try:
            exec_id, blocked_by = ledger.dispatch_execution(
                session_id=self._session_id,
                server_name=self.server_name,
                tool_name=tool_name,
                args_jcs_sha256=args_jcs_sha256,
                exec_id=exec_id,
                approval_id=approval_id,
            )
        except EmergencyFrozenError:
            await self._fail_preparation(ledger, exec_id, tool_name, approval_id, "emergency_freeze")
            await self._answer_locally(message, self._frozen_response(message, tool_name))
            return
        except ApprovalRaceLostError:
            await self._answer_locally(
                message,
                self._denied(
                    message.id, message.method, "SERVER_NOT_READY",
                    DrongoErrorCode.SERVER_NOT_READY,
                    "the approval can no longer be consumed", tool=tool_name,
                ),
            )
            return
        if blocked_by is not None:
            await self._fail_preparation(
                ledger, exec_id, tool_name, approval_id, "unknown_gate", error_code=-32010
            )
            await self._answer_locally(
                message, self._execution_unknown(message, tool_name, blocked_by, approval_id=approval_id)
            )
            return

        self._inflight[message.id] = (exec_id, tool_name)
        self._audit("APPROVAL_CONSUMED", approval_id=approval_id, tool=tool_name)
        self._audit(
            "TARGET_CALL_ALLOWED" if target_contract else "TOOL_CALL_ALLOWED",
            outcome=OUTCOME_ALLOWED, method=message.method, tool=tool_name, approval_id=approval_id,
        )
        if local:
            payload = self.on_client_response(message.id, self._discovery_response(message, tool_name))
            await self._answer_locally(message, payload)
            return
        if self._forward_client is None:
            self._inflight.pop(message.id, None)
            await self._fail_preparation(ledger, exec_id, tool_name, approval_id, "no_forwarder")
            await self._answer_locally(
                message,
                make_error_response(message.id, JSONRPC_INTERNAL_ERROR, "runtime session is closed"),
            )
            return
        await self._forward_client(message)

    def _audit_approval_wait(self, tool_name: str, status: str, started: float) -> None:
        fields = {"code": -32006} if status in {"EXPIRED", "DENIED"} else {}
        self._audit(
            "APPROVAL_WAIT", tool=tool_name, approval_status=status,
            duration_ms=(time.monotonic() - started) * 1000, **fields,
        )

    async def _refuse(
        self,
        ledger: ApprovalLedger,
        message: JsonRpcMessage,
        tool_name: str,
        approval_id: str,
        exec_id: str,
        record: Mapping[str, Any],
    ) -> None:
        """Answer a refusal with the code its reason carries (SPEC-v0.2 §5.3)."""
        status = record["status"]
        reason = record.get("decision_reason") or status.lower()
        await self._fail_preparation(ledger, exec_id, tool_name, approval_id, reason)
        if status == "CANCELLED":
            if reason == "drift_locked":
                payload = self._denied(
                    message.id, message.method, "LOCK_DRIFT", DrongoErrorCode.LOCK_DRIFT,
                    "session is drift locked; the pending approval was cancelled",
                    tool=tool_name,
                )
            else:
                payload = self._denied(
                    message.id, message.method, "SERVER_NOT_READY",
                    DrongoErrorCode.SERVER_NOT_READY,
                    "the pending approval was cancelled", tool=tool_name, approval_id=approval_id,
                )
        else:  # DENIED by a human, or EXPIRED by the watchdog
            payload = approval_error(
                message.id,
                reason="APPROVAL_TIMEOUT" if status == "EXPIRED" else "APPROVAL_DENIED",
                approval_id=approval_id,
            )
        await self._answer_locally(message, payload)

    async def _fail_preparation(
        self,
        ledger: ApprovalLedger,
        exec_id: str,
        tool_name: str,
        approval_id: str,
        reason: str,
        error_code: int | None = None,
    ) -> None:
        """Close the ledger's PREPARED record and audit the refusal (names only)."""
        code = int(DrongoErrorCode.APPROVAL_DENIED) if error_code is None else error_code
        try:
            ledger.fail_prepared_execution(exec_id, error_code=code)
        except Exception as exc:
            self._audit(
                "APPROVAL_LEDGER_ERROR", outcome=OUTCOME_DENIED, approval_id=approval_id,
                tool=tool_name, reason=reason, details={"cause": repr(exc)},
            )
            return
        self._audit(
            "APPROVAL_DENIED",
            outcome=OUTCOME_DENIED,
            approval_id=approval_id,
            tool=tool_name,
            reason=reason,
        )

    def on_client_response(
        self, client_id: Any, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Close the dispatch ledger for a finished `tools/call` and scrub injected
        secrets from the response before the bridge writes it to the client
        (SPEC-v0.2 §6.2, §7). Always returns the payload to write."""
        inflight = self._inflight.pop(client_id, None)
        ledger = self._store if isinstance(self._store, ApprovalLedger) else None
        if inflight is not None and ledger is not None:
            exec_id, tool_name = inflight
            error = payload.get("error")
            state = "FAILED" if error is not None else "COMPLETED"
            code = int(error["code"]) if isinstance(error, dict) and "code" in error else None
            try:
                finished = ledger.finish_execution(exec_id, state=state, error_code=code)
                if not finished and isinstance(ledger, SQLiteWALStateStore):
                    record = ledger.get_execution(exec_id)
                    if record is not None and record["state"] == "UNKNOWN":
                        return execution_unknown_error(client_id, exec_id=exec_id)
            except Exception as exc:
                self._audit(
                    "APPROVAL_LEDGER_ERROR", outcome=OUTCOME_DENIED, exec_id=exec_id,
                    tool=tool_name, details={"cause": repr(exc)},
                )
        if inflight is not None and not self._redaction_rules() and target_ledger_kind(inflight[1]) is not None:
            return {**payload, **{key: self._target_scrub(payload[key]) for key in ("result", "error") if key in payload}}
        return self.redact_outbound(payload)

    def redact_outbound(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        rules = self._redaction_rules()
        if not self._secrets and not rules:
            return dict(payload)
        try:
            redacted = dict(payload)
            total = 0
            redactions: dict[str, int] = {}
            for field in ("result", "error", "params"):
                if field in payload:
                    new_value, hits = redact_secret_values(payload[field], self._secrets)
                    if hits:
                        redacted[field] = new_value
                        redactions.update(hits)
                        total += sum(hits.values())
            if total:
                # "KEY=count" strings: the audit sink's key-based redaction would mask a
                # credential-shaped dict key, and the audit contract wants names + counts
                # (SPEC-v0.2 §7) -- a list carries both without tripping it.
                self._audit(
                    "EGRESS_REDACTED",
                    outcome=OUTCOME_DENIED,
                    redactions=[f"{key}={count}" for key, count in sorted(redactions.items())],
                    total=total,
                )
            if rules:
                for field in ("result", "error", "params"):
                    if field in redacted:
                        redacted[field] = self._target_scrub(redacted[field])
                return mask_response(redacted, rules)
            return redacted
        except Exception as exc:
            # Never let a redaction failure leak secrets: the client gets an internal
            # error instead of the upstream content.
            self._audit(
                "EGRESS_REDACTION_FAILED", outcome=OUTCOME_DENIED, details={"cause": type(exc).__name__}
            )
            return make_error_response(
                payload.get("id"), JSONRPC_INTERNAL_ERROR, "Response redaction failed"
            )

    def _cancel_approvals(self, reason: str) -> None:
        """Void this session's unconsumed approvals because verification state changed or
        the session closed (SPEC-v0.2 §5.6); the waiters answer from the ledger's reason."""
        ledger = self._store if isinstance(self._store, ApprovalLedger) else None
        if ledger is None:
            return
        try:
            ledger.cancel_session_approvals(self._session_id, decision_reason=reason)
        except Exception as exc:
            self._audit(
                "APPROVAL_LEDGER_ERROR", outcome=OUTCOME_DENIED, reason=reason,
                details={"cause": repr(exc)},
            )

    def _classify_tools_list(self, message: JsonRpcMessage) -> Mapping[str, Any] | Awaitable[None]:
        if self.launch_mode is LaunchMode.LOCK_MISSING_STUB:
            return self._denied(
                message.id, message.method, "LOCK_MISSING", DrongoErrorCode.LOCK_MISSING,
                "drongo.lock has no entry for this server",
            )
        if self.launch_mode is LaunchMode.DISABLED_STUB:
            # Zero-tool stub: nothing is exposed and nothing is started.
            return {"jsonrpc": "2.0", "id": message.id, "result": {"tools": []}}

        state = self._state.state
        if state is RuntimeState.READY:
            return self._tools_list_response(message.id)
        if state is RuntimeState.DRIFT_LOCKED:
            return self._denied(
                message.id, message.method, "LOCK_DRIFT", DrongoErrorCode.LOCK_DRIFT,
                self._state.drift_reason or "session is drift locked",
            )
        if self._state.is_verifying:
            return self._tools_list_after_verification(message.id)
        if state is RuntimeState.STARTING:
            return self._denied(
                message.id, message.method, "SERVER_NOT_READY", DrongoErrorCode.SERVER_NOT_READY,
                "runtime state is STARTING",
            )
        return make_error_response(message.id, JSONRPC_INTERNAL_ERROR, "runtime session is closed")

    def _tools_list_response(self, request_id: int | str | None) -> dict[str, Any]:
        """Single filtered page from the verified snapshot: no nextCursor, policy-pruned.

        Tools granted only through require_approval are visible as well -- their calls go
        through the one-shot approval (SPEC-v0.2 §3.4)."""
        effective = self._effective_policy
        if self._progressive:
            tools = visible_discovery_tools(effective, self.server_name)
            return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": tools}}
        tools = [
            tool
            for tool in self._verified_tools
            if evaluate_effective(effective, self.server_name, str(tool["name"])).action
            is not DecisionAction.DENY
        ]
        # Exact ID type (int or str) is preserved, as everywhere in the proxy.
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": tools}}

    async def _tools_list_after_verification(self, request_id: int | str | None) -> None:
        try:
            await self._wait_for_verified()
        except VerificationTimeout:
            payload = self._denied(
                request_id, "tools/list", "UPSTREAM_TIMEOUT", DrongoErrorCode.UPSTREAM_TIMEOUT,
                "tools/list waited for a verification that timed out",
            )
        except VerificationError as exc:
            payload = self._denied(
                request_id, "tools/list", "LOCK_DRIFT", DrongoErrorCode.LOCK_DRIFT, str(exc)
            )
        else:
            payload = self._tools_list_response(request_id)
        if self._send is not None:
            await self._send(payload)

    async def _wait_for_verified(self) -> None:
        """Block until the in-flight verification settles; raise when it cannot pass."""
        while True:
            verification = self._verification
            state = self._state.state
            if state is RuntimeState.READY:
                return
            if state is RuntimeState.DRIFT_LOCKED:
                raise VerificationError(self._state.drift_reason or "session is drift locked")
            if verification is None:
                raise VerificationError("no verification is in flight")
            # shield: a client that goes away must not cancel the shared verification.
            await asyncio.shield(verification.future)

    # -- state changes ----------------------------------------------------------

    def _transition(self, new_state: RuntimeState, reason: str) -> None:
        old = self._state.state
        self._state.transition(new_state, reason)
        self._store.record_transition(
            self._session_id,
            StateTransition(
                from_state=old.value, to_state=new_state.value, reason=reason, at=utc_now_iso()
            ),
            integrity_verified=self._state.integrity_verified,
        )

    def _lock_down(
        self, reason: str, *, details: Mapping[str, Any] | None = None
    ) -> None:
        """Terminal for the session: nothing leaves DRIFT_LOCKED except CLOSED."""
        self._enter_drift_locked(reason)
        self._audit(
            "LOCK_DRIFT",
            outcome=OUTCOME_DENIED,
            code=int(DrongoErrorCode.LOCK_DRIFT),
            reason=reason,
            details=dict(details or {}),
        )

    def set_pool_drift_reporter(self, report: Callable[[], None]) -> None:
        self._on_drift_locked = report

    def _enter_drift_locked(self, reason: str, *, report: bool = True) -> None:
        self._transition(RuntimeState.DRIFT_LOCKED, reason)
        self._cancel_approvals("drift_locked")
        if report and self._on_drift_locked is not None:
            self._on_drift_locked()

    def apply_pool_drift(self, pool_key: str) -> None:
        if self._state.state is RuntimeState.STARTING:
            self._pending_pool_drift = pool_key
            return
        if self._state.state in (RuntimeState.DRIFT_LOCKED, RuntimeState.CLOSED):
            return
        self._enter_drift_locked("pool drift", report=False)
        verification = self._verification
        if verification is not None and not verification.future.done():
            verification.future.set_exception(VerificationError("pool drift"))
            if verification.task is not None:
                verification.task.cancel()
        self._audit("LOCK_DRIFT", outcome=OUTCOME_DENIED, source="drongod", pool_key=pool_key)

    def _on_initialized(self) -> None:
        if self.launch_mode is not LaunchMode.LIVE:
            return
        if self._handshake_rejected or self._state.state is not RuntimeState.STARTING:
            return
        self._transition(RuntimeState.VERIFYING_INITIAL, "notifications/initialized")
        if self._pending_pool_drift is not None:
            self.apply_pool_drift(self._pending_pool_drift)
            return
        self._begin_verification("initial")

    def _begin_verification(self, trigger: str) -> None:
        """Start the single verification run; callers have already moved the FSM."""
        if self.active_verifications:
            raise RuntimeError("A verification is already running; probes are never concurrent.")
        loop = asyncio.get_running_loop()
        verification = _Verification(trigger=trigger, future=loop.create_future())
        self._verification = verification
        self._handler_error = None
        self._generation += 1  # approvals are bound to the generation they were asked in
        verification.future.add_done_callback(_consume_exception)
        verification.task = asyncio.create_task(
            self._run_verification(verification), name=f"drongo-verify-{trigger}"
        )

    # -- verification ------------------------------------------------------------

    async def _run_verification(self, verification: _Verification) -> None:
        timed_out: VerificationTimeout | None = None
        try:
            while True:
                tools, pages = await self._collect_tools_within_budget()
                verification.passes += 1
                drifts = diff_capabilities(self._lock_entry, self._snapshot(tools))
                if drifts:
                    raise VerificationDrift(drifts)
                if self._progressive and any(tool["name"] in DEFINITIONS for tool in tools):
                    raise VerificationError("upstream tool name collides with progressive discovery")
                self._verified_tools = tools
                self._record_verification(verification, "ok", {"pages": pages, "tools": len(tools)})
                self._audit(
                    "VERIFY_OK",
                    trigger=verification.trigger,
                    tools=len(tools),
                    pages=pages,
                    passes=verification.passes,
                )

                # A list_changed that arrived mid-pass is handled by the next pass of this
                # same run: serial, never a concurrent probe.
                if self._state.reverify_dirty:
                    self._state.reverify_dirty = False
                    self._audit("REVERIFY_DIRTY", passes=verification.passes)
                    if self._state.state is RuntimeState.VERIFYING_INITIAL:
                        self._transition(
                            RuntimeState.REVERIFYING, "list_changed during initial verification"
                        )
                    continue
                break

            self._state.integrity_verified = True
            self._transition(RuntimeState.READY, "verification passed")
            verification.future.set_result(None)
        except asyncio.CancelledError:
            verification.future.cancel()
            raise
        except VerificationTimeout as exc:
            # 1) Lock the session first: once the upstream is gone the bridge asks whether
            #    to keep serving the client, and only a drift-locked session answers yes.
            self._fail_safely(
                verification, exc, outcome="timeout", event="UPSTREAM_TIMEOUT",
                code=DrongoErrorCode.UPSTREAM_TIMEOUT, details={"timeout_ms": exc.timeout_ms},
                settle=False,
            )
            timed_out = exc
        except VerificationDrift as exc:
            self._fail_safely(
                verification, exc, outcome="drift", event="LOCK_DRIFT",
                code=DrongoErrorCode.LOCK_DRIFT,
                details={"drifts": [drift.detail for drift in exc.drifts]},
            )
        except Exception as exc:
            self._fail_safely(
                verification, VerificationError(f"verification failed: {exc}"), outcome="error",
                event="LOCK_DRIFT", code=DrongoErrorCode.LOCK_DRIFT, details={"cause": repr(exc)},
            )
        finally:
            if timed_out is None:
                self._settle_or_lock(verification)
        if timed_out is not None:
            # 2) Take the upstream process group down, 3) then wake the waiters, so a
            #    client that learns about the timeout finds the upstream already gone.
            await self._reclaim_upstream_group()
            self._settle_or_lock(verification, timed_out)

    async def _reclaim_upstream_group(self) -> None:
        if self._reclaim_upstream is None:
            return
        try:
            await self._reclaim_upstream()
        except Exception as exc:
            self._audit(
                "UPSTREAM_RECLAIM_FAILED",
                outcome=OUTCOME_DENIED,
                code=int(DrongoErrorCode.UPSTREAM_TIMEOUT),
                details={"cause": repr(exc)},
            )

    def _fail_safely(self, verification: _Verification, error: VerificationError, **kwargs: Any) -> None:
        """Run the failure handler; if it is itself buggy, the safety net still settles waiters."""
        try:
            self._fail_verification(verification, error, **kwargs)
        except Exception as handler_error:
            self._handler_error = repr(handler_error)

    def _settle_or_lock(
        self, verification: _Verification, error: VerificationError | None = None
    ) -> None:
        """Safety net: waiting clients must never hang, even if failure handling itself failed."""
        if verification.future.done():
            return
        try:
            if self._state.state not in (RuntimeState.DRIFT_LOCKED, RuntimeState.CLOSED):
                self._lock_after_handler_failure()
        finally:
            verification.future.set_exception(
                error if error is not None else VerificationError(_DID_NOT_SETTLE)
            )

    def _lock_after_handler_failure(self) -> None:
        """A buggy failure handler left the session unlocked: lock it and say why."""
        if self._state.state is RuntimeState.CLOSED:
            return
        self._enter_drift_locked(_DID_NOT_SETTLE)
        try:
            self._audit(
                "LOCK_DRIFT",
                outcome=OUTCOME_DENIED,
                code=int(DrongoErrorCode.LOCK_DRIFT),
                reason=_DID_NOT_SETTLE,
                details={"handler_error": self._handler_error},
            )
        except Exception:
            pass  # auditing this path is best effort; settling the waiters is not

    def _record_verification(
        self, verification: _Verification, outcome: str, detail: dict[str, Any]
    ) -> None:
        self._store.record_verification(
            self._session_id,
            VerificationRecord(
                trigger=verification.trigger,
                outcome=outcome,
                detail={"passes": verification.passes, **detail},
                at=utc_now_iso(),
            ),
        )

    def _fail_verification(
        self,
        verification: _Verification,
        error: VerificationError,
        *,
        outcome: str,
        event: str,
        code: DrongoErrorCode,
        details: Mapping[str, Any] | None = None,
        settle: bool = True,
    ) -> None:
        # Extra fields go under one `details` mapping so they can never shadow a reserved key.
        details = dict(details or {})
        self._record_verification(verification, outcome, {"reason": str(error), **details})
        self._enter_drift_locked(f"verification {outcome}: {error}")
        self._audit(event, outcome=OUTCOME_DENIED, code=int(code), reason=str(error), details=details)
        if settle:
            verification.future.set_exception(error)

    async def _collect_tools_within_budget(self) -> tuple[list[dict[str, Any]], int]:
        """Collect every tools/list page inside one total probe_timeout_ms budget."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._probe_timeout_ms / 1000.0

        def remaining_ms() -> int:
            return max(0, math.ceil((deadline - loop.time()) * 1000.0))

        async def fetch_page(cursor: str | None) -> Mapping[str, Any]:
            if self._request_upstream is None:
                raise VerificationError("no upstream transport is attached")
            params = {"cursor": cursor} if cursor is not None else None
            self._probes_in_flight += 1
            try:
                return await self._request_upstream("tools/list", params, timeout_ms=remaining_ms())
            finally:
                self._probes_in_flight -= 1

        async def run_pass() -> tuple[list[dict[str, Any]], int]:
            await self._await_handshake()
            collection = await collect_all_tools(fetch_page)
            return collection.tools, collection.pages

        try:
            return await asyncio.wait_for(run_pass(), timeout=self._probe_timeout_ms / 1000.0)
        except TimeoutError as exc:
            # The outer budget or a request that used up the remaining budget: same outcome.
            raise VerificationTimeout(self._probe_timeout_ms) from exc

    async def _await_handshake(self) -> dict[str, Any]:
        if self._handshake is not None:
            return self._handshake
        if self._handshake_waiter is None:
            self._handshake_waiter = asyncio.get_running_loop().create_future()
        return await asyncio.shield(self._handshake_waiter)

    def _snapshot(self, tools: list[dict[str, Any]]) -> LockEntry:
        """Build the live L3/L4 view of `tools` to compare against the locked entry."""
        locked = self._lock_entry
        if locked is None:
            raise VerificationError("no lock entry to verify against")
        handshake = self._handshake or {}
        capabilities = handshake.get("capabilities")
        snapshot = snapshot_tools(tools)
        return LockEntry(
            l1_launch_hash=locked.l1_launch_hash,
            l2=dict(locked.l2),
            l3_tools=snapshot.l3_tools,
            l4_capabilities=build_l4_capabilities(
                handshake.get("protocolVersion"),
                capabilities if isinstance(capabilities, Mapping) else {},
                snapshot.l3_tools,
            ),
            static_warnings=[],
            tool_def_jcs_bytes=snapshot.tool_def_jcs_bytes,
            estimated_tool_def_tokens=snapshot.estimated_tool_def_tokens,
        )

    # -- lifecycle --------------------------------------------------------------

    def mark_closed(self, reason: str = "client closed") -> None:
        """Move to CLOSED (from any live state) and audit the end of the session."""
        if self._state.state is RuntimeState.CLOSED:
            return
        if getattr(self, "_resource_limited", False) and isinstance(self._store, SQLiteWALStateStore):
            self._store.mark_session_targets_unknown(self._session_id, all_dispatched=True)
        self._transition(RuntimeState.CLOSED, reason)
        self._cancel_approvals("session_closed")
        self._audit("SESSION_CLOSED", reason=reason)

    async def close(self) -> None:
        """Stop a running verification; called when the session ends."""
        self._closed = True
        verification = self._verification
        if verification is not None and verification.task is not None and not verification.task.done():
            verification.task.cancel()
            await asyncio.gather(verification.task, return_exceptions=True)
