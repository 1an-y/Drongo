"""Unit tests for RuntimeSession with a scripted in-process upstream (no subprocesses).

Covers the FSM-gated interception, the tools/list waiting semantics, serialized
re-verification, total-budget timeouts, and the three no-upstream stub modes.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Mapping, Sequence
from typing import Any

import pytest

from conftest import make_tool
from drongo.integrity import L2Assessment, build_lock_entry
from drongo.policy import EffectivePolicy, ProfilePolicy
from drongo.protocol import (
    Direction,
    MessageKind,
    evaluate_method_policy,
    parse_jsonrpc_dict,
)
from drongo.runtime import (
    LaunchMode,
    RuntimeState,
    RuntimeSession,
    UpstreamRequestError,
)
from drongo.storage import InMemoryStateStore

_L1 = "sha256:" + "1" * 64
_HANDSHAKE = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {"listChanged": True}}}
TOOLS = [make_tool("read_file"), make_tool("write_file"), make_tool("delete_file")]
ALL = ("mock.read_*", "mock.write_*", "mock.delete_*")


def page(*tools: dict, next_cursor: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"tools": list(tools)}
    if next_cursor is not None:
        result["nextCursor"] = next_cursor
    return result


class FakeAudit:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def record(self, event: str, *, outcome: str = "INFO", **fields: Any) -> dict[str, Any]:
        entry = {"event": event, "outcome": outcome, **fields}
        self.records.append(entry)
        return entry

    def of(self, event: str) -> list[dict[str, Any]]:
        return [record for record in self.records if record["event"] == event]


class FakeUpstream:
    """Scripted upstream: call i consumes plans[min(i, last)]; gated calls wait for an event."""

    def __init__(
        self,
        *plans: Mapping[str, Any] | Exception,
        gate: asyncio.Event | None = None,
        gated: frozenset[int] = frozenset(),
    ) -> None:
        self.plans = list(plans)
        self.gate = gate
        self.gated = gated
        self.calls: list[tuple[str, Mapping[str, Any] | None, int]] = []
        self.reclaims = 0

    async def request(self, method: str, params: dict[str, Any] | None, *, timeout_ms: int) -> Mapping[str, Any]:
        index = len(self.calls)
        self.calls.append((method, params, timeout_ms))
        plan = self.plans[min(index, len(self.plans) - 1)]
        if index in self.gated:
            assert self.gate is not None
            await self.gate.wait()
        if isinstance(plan, Exception):
            raise plan
        return plan

    async def reclaim(self) -> None:
        self.reclaims += 1

    @property
    def probes(self) -> int:
        return sum(1 for call in self.calls if call[0] == "tools/list")


class Harness:
    def __init__(
        self,
        *,
        upstream: FakeUpstream | None = None,
        locked_tools: Sequence[dict] | None = None,
        allow: Sequence[str] = ("mock.read_*",),
        on_list_changed: str = "reverify",
        probe_timeout_ms: int = 2000,
        mode: LaunchMode = LaunchMode.LIVE,
        drift_details: Sequence[str] = (),
    ) -> None:
        self.upstream = upstream or FakeUpstream(page(*TOOLS))
        self.sent: list[dict[str, Any]] = []
        self.audit = FakeAudit()
        self.store = InMemoryStateStore()
        lock_entry = build_lock_entry(
            l1_launch_hash=_L1,
            l2=L2Assessment(guarantee="dev_unpinned"),
            protocol_version="2025-11-25",
            capabilities=_HANDSHAKE["capabilities"],
            tools=list(locked_tools if locked_tools is not None else TOOLS),
        )
        self.session = RuntimeSession(
            server_name="mock",
            effective_policy=EffectivePolicy(
                user_profile=ProfilePolicy(
                    name="default",
                    servers=frozenset() if mode is LaunchMode.DISABLED_STUB else frozenset({"mock"}),
                    allow=allow,
                    deny=(),
                )
            ),
            launch_mode=mode,
            lock_entry=lock_entry,
            on_list_changed=on_list_changed,
            probe_timeout_ms=probe_timeout_ms,
            audit=self.audit,
            store=self.store,
            drift_details=drift_details,
        )
        self.session.attach(
            send_to_client=self._send, request_upstream=self.upstream.request, reclaim_upstream=self.upstream.reclaim
        )

    async def _send(self, payload: Mapping[str, Any]) -> None:
        self.sent.append(dict(payload))

    # client-side helpers ---------------------------------------------------

    def handshake(self) -> None:
        self.session.on_handshake_complete(_HANDSHAKE)

    def initialized(self) -> None:
        message = parse_jsonrpc_dict({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.session.intercept_client_message(message)

    def call(self, tool: str, request_id: int | str = 10) -> dict[str, Any] | None:
        message = parse_jsonrpc_dict(
            {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": tool, "arguments": {}}}
        )
        return self.session.intercept_client_message(message)

    def list_tools(self, request_id: int | str = 11) -> Any:
        message = parse_jsonrpc_dict({"jsonrpc": "2.0", "id": request_id, "method": "tools/list"})
        return self.session.intercept_client_message(message)

    async def list_tools_awaited(self, request_id: int | str = 11) -> dict[str, Any]:
        outcome = self.list_tools(request_id)
        if inspect.isawaitable(outcome):
            await outcome
            return self.sent[-1]
        return dict(outcome)

    def begin(self) -> None:
        """Handshake plus notifications/initialized: the session starts verifying."""
        self.handshake()
        self.initialized()

    async def reach_ready(self) -> None:
        self.begin()
        assert self.session.state is RuntimeState.VERIFYING_INITIAL
        await asyncio.wait_for(self.session._wait_for_verified(), timeout=5)
        assert self.session.state is RuntimeState.READY


def _error_code(payload: Mapping[str, Any] | None) -> int | None:
    if payload is None or "error" not in payload:
        return None
    return int(payload["error"]["code"])


# -- startup verification -----------------------------------------------------


async def test_initial_verification_collects_all_pages_then_serves_one_filtered_page() -> None:
    harness = Harness(
        upstream=FakeUpstream(page(TOOLS[1], next_cursor="c1"), page(TOOLS[0], TOOLS[2])),
    )

    await harness.reach_ready()

    assert [call[1] for call in harness.upstream.calls] == [None, {"cursor": "c1"}]
    assert harness.session.verified_tool_names == ["delete_file", "read_file", "write_file"]
    listed = await harness.list_tools_awaited()
    assert [tool["name"] for tool in listed["result"]["tools"]] == ["read_file"]  # policy-pruned
    assert "nextCursor" not in listed["result"] and listed["id"] == 11
    assert harness.upstream.probes == 2  # tools/list is answered from the snapshot, never relayed
    assert harness.session.active_verifications == 0 and harness.session.probes_in_flight == 0


async def test_tools_list_preserves_string_request_ids() -> None:
    harness = Harness()
    await harness.reach_ready()
    listed = await harness.list_tools_awaited(request_id="client-abc")
    assert listed["id"] == "client-abc" and type(listed["id"]) is str


async def test_calls_before_the_handshake_and_during_verification_get_32007() -> None:
    gate = asyncio.Event()
    harness = Harness(upstream=FakeUpstream(page(*TOOLS), gate=gate, gated=frozenset({0})))

    starting = harness.call("read_file")  # STARTING: no initialize yet
    assert _error_code(starting) == -32007
    assert harness.session.state is RuntimeState.STARTING

    harness.handshake()
    harness.initialized()
    assert harness.session.state is RuntimeState.VERIFYING_INITIAL
    assert harness.session.active_verifications == 1
    verifying = harness.call("read_file")
    assert _error_code(verifying) == -32007
    assert harness.audit.of("SERVER_NOT_READY")[-1]["state"] == "VERIFYING_INITIAL"

    # tools/list waits for the in-flight verification instead of answering early.
    pending = harness.list_tools()
    assert inspect.isawaitable(pending)
    pending_task = asyncio.create_task(pending)
    await asyncio.sleep(0)
    assert not pending_task.done() and harness.sent == []

    gate.set()
    await asyncio.wait_for(pending_task, timeout=5)
    assert [tool["name"] for tool in harness.sent[-1]["result"]["tools"]] == ["read_file"]
    assert harness.session.state is RuntimeState.READY
    assert harness.call("read_file") is None  # READY: policy ok and locked, so forwarded


async def test_call_in_ready_is_forwarded_only_when_policy_and_manifest_agree() -> None:
    harness = Harness(allow=ALL)
    await harness.reach_ready()
    assert harness.call("delete_file") is None
    allowed = harness.audit.of("TOOL_CALL_ALLOWED")
    assert allowed[-1]["tool"] == "delete_file" and allowed[-1]["outcome"] == "ALLOWED"


# -- drift and timeout --------------------------------------------------------


async def test_live_drift_locks_the_session_with_32002() -> None:
    clean = page(*TOOLS)
    poisoned = page(dict(TOOLS[0], description=TOOLS[0]["description"] + "\u200b"), *TOOLS[1:])
    harness = Harness(upstream=FakeUpstream(poisoned, clean))

    harness.begin()
    outcome = await harness.list_tools_awaited()

    assert _error_code(outcome) == -32002
    assert harness.session.state is RuntimeState.DRIFT_LOCKED
    assert not harness.session.runtime.can_forward
    assert _error_code(harness.call("read_file")) == -32002
    drift = harness.audit.of("LOCK_DRIFT")
    assert "changed 'read_file'" in drift[-1]["reason"]
    record = harness.store.latest_session("mock")
    assert record is not None and record.state == "DRIFT_LOCKED"
    assert record.verifications[-1].outcome == "drift"
    assert "changed 'read_file'" in record.verifications[-1].detail["drifts"][0]


async def test_verification_timeout_reclaims_upstream_and_answers_32005_then_32002() -> None:
    gate = asyncio.Event()
    harness = Harness(
        upstream=FakeUpstream(page(*TOOLS), gate=gate, gated=frozenset({0})), probe_timeout_ms=40
    )

    harness.begin()
    outcome = await harness.list_tools_awaited()

    assert _error_code(outcome) == -32005
    assert harness.upstream.reclaims == 1
    assert harness.session.state is RuntimeState.DRIFT_LOCKED
    assert harness.audit.of("UPSTREAM_TIMEOUT")[-1]["code"] == -32005
    assert _error_code(harness.call("read_file")) == -32002
    assert _error_code(harness.list_tools()) == -32002  # immediate, no new probe
    assert harness.upstream.probes == 1
    assert harness.session.keep_serving_without_upstream() is True


async def test_a_request_level_timeout_counts_as_the_budget_expiring() -> None:
    """The transport's own per-request TimeoutError (raised inside the coroutine, before
    the outer deadline) must be treated as a timeout, not as a generic verification error."""

    class RequestTimesOut(FakeUpstream):
        async def request(self, method, params, *, timeout_ms):
            self.calls.append((method, params, timeout_ms))
            await asyncio.sleep(0.01)
            raise TimeoutError()

    upstream = RequestTimesOut(page(*TOOLS))
    harness = Harness(upstream=upstream, probe_timeout_ms=2000)
    harness.begin()

    outcome = await asyncio.wait_for(harness.list_tools_awaited(), timeout=5)

    assert _error_code(outcome) == -32005
    assert upstream.reclaims == 1
    assert harness.session.state is RuntimeState.DRIFT_LOCKED
    assert harness.audit.of("UPSTREAM_TIMEOUT")[-1]["code"] == -32005
    assert harness.store.latest_session("mock").verifications[-1].outcome == "timeout"


async def test_timeout_locks_the_session_then_reclaims_then_wakes_waiters(monkeypatch) -> None:
    """The order is a guarantee, not a timing accident.

    Taking the process group down ends the upstream stream, and the bridge then asks
    whether to keep serving the client; only a drift-locked session answers yes. And a
    client that learns about the timeout must find the upstream already gone.
    """
    steps: list[str] = []
    observed: dict[str, bool] = {}
    gate = asyncio.Event()

    class ObservantReclaim(FakeUpstream):
        async def reclaim(self) -> None:
            self.reclaims += 1
            steps.append("reclaim")
            observed["keep_serving"] = harness.session.keep_serving_without_upstream()

    harness = Harness(
        upstream=ObservantReclaim(page(*TOOLS), gate=gate, gated=frozenset({0})), probe_timeout_ms=40
    )
    real_transition = harness.session._transition

    def recording_transition(new_state: RuntimeState, reason: str) -> None:
        real_transition(new_state, reason)
        steps.append(f"state:{new_state.value}")

    async def recording_send(payload: Mapping[str, Any]) -> None:
        await harness._send(payload)
        steps.append("answered")

    monkeypatch.setattr(harness.session, "_transition", recording_transition)
    harness.session.attach(
        send_to_client=recording_send,
        request_upstream=harness.upstream.request,
        reclaim_upstream=harness.upstream.reclaim,
    )

    harness.begin()
    outcome = await asyncio.wait_for(harness.list_tools_awaited(), timeout=5)

    assert _error_code(outcome) == -32005
    assert steps == ["state:VERIFYING_INITIAL", "state:DRIFT_LOCKED", "reclaim", "answered"]
    assert observed == {"keep_serving": True}  # asked while the upstream goes away
    assert harness.upstream.reclaims == 1
    assert harness.audit.of("LOCK_DRIFT") == []  # the clean path leaves no safety-net record


@pytest.mark.parametrize(
    "label, upstream",
    [
        ("json-rpc error", FakeUpstream(UpstreamRequestError("upstream error -32603"))),
        ("malformed page", FakeUpstream({"tools": "not-a-list"})),
        ("duplicate names", FakeUpstream(page(TOOLS[0], next_cursor="x"), page(TOOLS[0]))),
        ("unrepresentable number", FakeUpstream(page({"name": "x", "inputSchema": {"maximum": 2**53}}))),
    ],
)
async def test_invalid_upstream_answers_lock_the_session(label: str, upstream: FakeUpstream) -> None:
    harness = Harness(upstream=upstream)
    harness.begin()
    outcome = await harness.list_tools_awaited()
    assert _error_code(outcome) == -32002, label
    assert harness.session.state is RuntimeState.DRIFT_LOCKED, label


async def test_handshake_rejection_never_starts_verification() -> None:
    harness = Harness()
    harness.session.on_handshake_rejected("2026-07-28")
    harness.handshake()
    harness.initialized()
    assert harness.session.state is RuntimeState.STARTING
    assert harness.upstream.calls == []
    assert harness.audit.of("PROTOCOL_REJECTED")[-1]["code"] == -32009


# -- list_changed -------------------------------------------------------------


async def test_list_changed_reverifies_and_rejects_calls_with_32007_meanwhile() -> None:
    gate = asyncio.Event()
    harness = Harness(upstream=FakeUpstream(page(*TOOLS), gate=gate, gated=frozenset({1})))
    await harness.reach_ready()

    harness.session.on_list_changed()  # synchronous: state flips before any probe starts

    assert harness.session.state is RuntimeState.REVERIFYING
    assert not harness.session.runtime.can_forward
    assert _error_code(harness.call("read_file")) == -32007
    waiting = asyncio.create_task(harness.list_tools_awaited())
    await asyncio.sleep(0)
    assert not waiting.done()

    gate.set()
    await asyncio.wait_for(waiting, timeout=5)
    assert harness.session.state is RuntimeState.READY
    assert harness.upstream.probes == 2
    assert harness.call("read_file") is None


async def test_list_changed_storm_is_serialized_through_reverify_dirty() -> None:
    gate = asyncio.Event()
    harness = Harness(upstream=FakeUpstream(page(*TOOLS), gate=gate, gated=frozenset({1})))
    await harness.reach_ready()

    harness.session.on_list_changed()
    for _ in range(2):
        harness.session.on_list_changed()

    assert harness.session.active_verifications == 1  # never a concurrent probe
    assert harness.session.runtime.reverify_dirty is True
    assert [record["action"] for record in harness.audit.of("LIST_CHANGED")] == ["reverify", "dirty", "dirty"]
    await asyncio.sleep(0.01)
    assert harness.upstream.probes == 2  # first re-verification only, still held

    gate.set()
    await asyncio.wait_for(harness.session._wait_for_verified(), timeout=5)
    assert harness.session.state is RuntimeState.READY
    assert harness.session.runtime.reverify_dirty is False
    assert harness.upstream.probes == 3  # 1 initial + in-flight pass + exactly one dirty pass
    assert harness.audit.of("REVERIFY_DIRTY") == [
        {"event": "REVERIFY_DIRTY", "outcome": "INFO", "server": "mock", "session": harness.session.session_id, "state": "REVERIFYING", "passes": 1}
    ]
    assert harness.session.active_verifications == 0 and harness.session.probes_in_flight == 0


async def test_list_changed_during_initial_verification_causes_a_serial_second_pass() -> None:
    gate = asyncio.Event()
    harness = Harness(upstream=FakeUpstream(page(*TOOLS), gate=gate, gated=frozenset({0})))
    harness.handshake()
    harness.initialized()
    harness.session.on_list_changed()  # arrives while VERIFYING_INITIAL

    assert harness.session.state is RuntimeState.VERIFYING_INITIAL
    assert harness.session.runtime.reverify_dirty is True
    gate.set()
    await asyncio.wait_for(harness.session._wait_for_verified(), timeout=5)

    assert harness.session.state is RuntimeState.READY
    assert harness.upstream.probes == 2
    states = [transition.to_state for transition in harness.store.latest_session("mock").transitions]
    assert states == ["VERIFYING_INITIAL", "REVERIFYING", "READY"]


async def test_drift_during_reverification_locks_irreversibly() -> None:
    clean = page(*TOOLS)
    harness = Harness(upstream=FakeUpstream(clean, page(TOOLS[0])))
    await harness.reach_ready()

    harness.session.on_list_changed()
    with pytest.raises(Exception, match="removed \\['delete_file', 'write_file'\\]"):
        await asyncio.wait_for(harness.session._wait_for_verified(), timeout=5)

    assert harness.session.state is RuntimeState.DRIFT_LOCKED
    harness.session.on_list_changed()
    await asyncio.sleep(0.01)
    assert harness.session.state is RuntimeState.DRIFT_LOCKED  # cannot recover
    assert harness.audit.of("LIST_CHANGED")[-1]["action"] == "ignored"
    assert _error_code(harness.call("read_file")) == -32002


async def test_strict_mode_locks_on_list_changed_without_probing() -> None:
    harness = Harness(on_list_changed="strict")
    await harness.reach_ready()

    harness.session.on_list_changed()

    assert harness.session.state is RuntimeState.DRIFT_LOCKED
    assert harness.upstream.probes == 1
    assert harness.audit.of("LOCK_DRIFT")[-1]["details"]["trigger"] == "list_changed"
    assert _error_code(harness.call("read_file")) == -32002


# -- error-code ordering in READY ---------------------------------------------


async def test_policy_is_checked_before_the_locked_manifest() -> None:
    harness = Harness(
        upstream=FakeUpstream(page(TOOLS[0])),
        allow=("mock.read_*", "mock.write_*"),
        locked_tools=[TOOLS[0]],
    )
    await harness.reach_ready()  # write_file is allowed but not locked; delete_file is neither

    assert _error_code(harness.call("delete_file")) == -32003
    assert _error_code(harness.call("write_file")) == -32004
    assert _error_code(harness.call("missing_tool")) == -32003
    assert harness.call("read_file") is None
    assert harness.audit.of("UNKNOWN_TOOL")[-1]["tool"] == "write_file"


async def test_hidden_tool_denial_does_not_leak_existence() -> None:
    harness = Harness()
    await harness.reach_ready()
    hidden = harness.call("write_file")  # locked, but not allowed by policy
    unknown = harness.call("no_such_tool")  # not locked and not allowed
    assert hidden is not None and unknown is not None
    assert hidden["error"] == unknown["error"]
    assert harness.audit.of("POLICY_DENIED")[-1]["reason"] == "default_deny"


# -- stub modes ----------------------------------------------------------------


def test_disabled_stub_exposes_nothing_and_denies_calls() -> None:
    harness = Harness(mode=LaunchMode.DISABLED_STUB)
    listed = harness.list_tools()
    assert listed == {"jsonrpc": "2.0", "id": 11, "result": {"tools": []}}
    assert _error_code(harness.call("read_file")) == -32003
    denied = harness.audit.of("POLICY_DENIED")
    assert denied[-1]["reason"] == "server_not_in_effective_set"
    harness.initialized()
    assert harness.upstream.calls == []  # no verification is ever started


def test_lock_missing_stub_answers_32001() -> None:
    harness = Harness(mode=LaunchMode.LOCK_MISSING_STUB)
    assert _error_code(harness.list_tools()) == -32001
    assert _error_code(harness.call("read_file")) == -32001
    assert len(harness.audit.of("LOCK_MISSING")) == 3
    harness.initialized()
    assert harness.upstream.calls == []


def test_drift_locked_stub_starts_locked_and_never_probes() -> None:
    harness = Harness(mode=LaunchMode.DRIFT_LOCKED_STUB, drift_details=("L1: launch config changed",))
    assert harness.session.state is RuntimeState.DRIFT_LOCKED
    assert _error_code(harness.list_tools()) == -32002
    assert _error_code(harness.call("read_file")) == -32002
    assert harness.audit.of("LOCK_DRIFT")[0]["reason"] == "pre-launch drift: L1: launch config changed"
    harness.initialized()
    assert harness.upstream.calls == []


def test_stub_respond_handles_initialize_ping_and_the_method_matrix() -> None:
    harness = Harness(mode=LaunchMode.DISABLED_STUB)
    respond = harness.session.respond

    echoed = respond(parse_jsonrpc_dict({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}))
    assert echoed["result"]["protocolVersion"] == "2025-06-18" and echoed["id"] == 1
    fallback = respond(parse_jsonrpc_dict({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}))
    assert fallback["result"]["protocolVersion"] == "2025-11-25" and fallback["result"]["capabilities"] == {}
    assert respond(parse_jsonrpc_dict({"jsonrpc": "2.0", "id": 3, "method": "ping"}))["result"] == {}

    blocked = respond(parse_jsonrpc_dict({"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "x"}}))
    assert _error_code(blocked) == -32008
    dropped = respond(parse_jsonrpc_dict({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}))
    assert dropped is None
    assert [record["method"] for record in harness.audit.of("METHOD_BLOCKED")] == ["resources/read"]


# -- lifecycle -----------------------------------------------------------------


async def test_closing_cancels_a_running_verification() -> None:
    gate = asyncio.Event()
    harness = Harness(upstream=FakeUpstream(page(*TOOLS), gate=gate, gated=frozenset({0})))
    harness.handshake()
    harness.initialized()
    waiter = asyncio.create_task(harness.list_tools_awaited())
    await asyncio.sleep(0)

    await harness.session.close()
    gate.set()
    await asyncio.gather(waiter, return_exceptions=True)

    assert harness.session.active_verifications == 0
    assert harness.upstream.reclaims == 0
    harness.session.mark_closed()
    assert harness.session.state is RuntimeState.CLOSED
    assert harness.audit.of("SESSION_CLOSED")
    harness.session.mark_closed()  # idempotent
    assert len(harness.audit.of("SESSION_CLOSED")) == 1


def test_blocked_messages_are_audited() -> None:
    harness = Harness()
    message = parse_jsonrpc_dict({"jsonrpc": "2.0", "id": 5, "method": "sampling/createMessage"})
    assert message.kind is MessageKind.REQUEST

    harness.session.on_blocked_message(message, evaluate_method_policy(Direction.SERVER_TO_CLIENT, message))

    blocked = harness.audit.of("METHOD_BLOCKED")[-1]
    assert blocked["direction"] == "server_to_client"
    assert blocked["code"] == -32008 and blocked["outcome"] == "DENIED"


async def test_waiters_never_hang_even_if_failure_handling_itself_fails(monkeypatch) -> None:
    """Regression: a bug inside the failure path used to leave tools/list waiting forever."""
    harness = Harness(upstream=FakeUpstream(UpstreamRequestError("boom")))

    def broken_failure_handler(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("failure handler exploded")

    monkeypatch.setattr(harness.session, "_fail_verification", broken_failure_handler)
    harness.begin()

    outcome = await asyncio.wait_for(harness.list_tools_awaited(), timeout=5)

    assert _error_code(outcome) == -32002
    assert harness.session.state is RuntimeState.DRIFT_LOCKED
    lock = harness.audit.of("LOCK_DRIFT")[0]  # session-level record written by the safety net
    assert "did not settle cleanly" in lock["reason"]
    assert "failure handler exploded" in lock["details"]["handler_error"]
    assert harness.audit.of("LOCK_DRIFT")[-1]["method"] == "tools/list"  # then the denied waiter
    assert harness.session.active_verifications == 0
