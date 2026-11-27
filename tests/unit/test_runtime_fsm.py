"""Unit tests for the ServerRuntimeState FSM and the pre-launch mode decision."""

from __future__ import annotations

import pytest

from drongo.integrity import LayerDrift, L2Assessment, build_lock_entry
from drongo.runtime import (
    NOT_READY_STATES,
    VERIFYING_STATES,
    InvalidTransitionError,
    LaunchMode,
    RuntimeState,
    ServerRuntimeState,
    decide_launch_mode,
    requires_upstream,
)
from conftest import make_tool

_L1 = "sha256:" + "1" * 64

# Every edge the frozen spec defines (SPEC-v0.1.1 section 5.4).
ALLOWED_EDGES = {
    RuntimeState.STARTING: frozenset(
        {RuntimeState.VERIFYING_INITIAL, RuntimeState.CLOSED}
    ),
    RuntimeState.VERIFYING_INITIAL: frozenset(
        {RuntimeState.READY, RuntimeState.REVERIFYING, RuntimeState.DRIFT_LOCKED, RuntimeState.CLOSED}
    ),
    RuntimeState.READY: frozenset(
        {RuntimeState.REVERIFYING, RuntimeState.DRIFT_LOCKED, RuntimeState.CLOSED}
    ),
    RuntimeState.REVERIFYING: frozenset(
        {RuntimeState.READY, RuntimeState.DRIFT_LOCKED, RuntimeState.CLOSED}
    ),
    RuntimeState.DRIFT_LOCKED: frozenset({RuntimeState.CLOSED}),
    RuntimeState.CLOSED: frozenset(),
}


@pytest.mark.parametrize("source", list(RuntimeState))
def test_only_specified_edges_are_allowed(source: RuntimeState) -> None:
    for target in RuntimeState:
        runtime = ServerRuntimeState(state=source, integrity_verified=source is RuntimeState.READY)
        if target in ALLOWED_EDGES[source]:
            runtime.transition(target, "test")
            assert runtime.state is target
        else:
            with pytest.raises(InvalidTransitionError, match=f"{source.value} -> {target.value}"):
                runtime.transition(target, "test")


def test_drift_locked_is_irreversible_until_closed() -> None:
    runtime = ServerRuntimeState(state=RuntimeState.DRIFT_LOCKED, drift_reason="drift")
    for target in (RuntimeState.READY, RuntimeState.REVERIFYING, RuntimeState.VERIFYING_INITIAL):
        with pytest.raises(InvalidTransitionError):
            runtime.transition(target, "attempt to recover")
    runtime.transition(RuntimeState.CLOSED, "client closed")


def test_integrity_flag_only_survives_in_ready() -> None:
    runtime = ServerRuntimeState()
    assert not runtime.can_forward
    runtime.transition(RuntimeState.VERIFYING_INITIAL, "initialized")
    runtime.integrity_verified = True
    assert not runtime.can_forward  # verifying states never forward
    runtime.transition(RuntimeState.READY, "ok")
    assert runtime.can_forward
    runtime.transition(RuntimeState.REVERIFYING, "list_changed")
    assert runtime.integrity_verified is False and not runtime.can_forward


def test_drift_reason_is_kept_and_later_states_do_not_clear_it() -> None:
    runtime = ServerRuntimeState(state=RuntimeState.REVERIFYING)
    runtime.transition(RuntimeState.DRIFT_LOCKED, "L3 drift on page 3")
    assert runtime.drift_reason == "L3 drift on page 3"
    runtime.transition(RuntimeState.CLOSED, "eof")
    assert runtime.drift_reason == "L3 drift on page 3"


def test_state_groupings() -> None:
    assert VERIFYING_STATES == {RuntimeState.VERIFYING_INITIAL, RuntimeState.REVERIFYING}
    assert NOT_READY_STATES == {
        RuntimeState.STARTING,
        RuntimeState.VERIFYING_INITIAL,
        RuntimeState.REVERIFYING,
    }
    runtime = ServerRuntimeState(state=RuntimeState.REVERIFYING)
    assert runtime.is_verifying
    runtime.transition(RuntimeState.DRIFT_LOCKED, "drift")
    assert not runtime.is_verifying


def test_decide_launch_mode_applies_the_offline_gate_in_spec_order() -> None:
    entry = build_lock_entry(
        l1_launch_hash=_L1,
        l2=L2Assessment(guarantee="dev_unpinned"),
        protocol_version="2025-11-25",
        capabilities={},
        tools=[make_tool("read_file")],
    )
    drift = LayerDrift("L1", "launch config changed")

    # Being outside S_eff wins over everything: the server is never started either way.
    assert decide_launch_mode(in_effective_set=False, lock_entry=None, drifts=[drift]) is LaunchMode.DISABLED_STUB
    assert decide_launch_mode(in_effective_set=False, lock_entry=entry, drifts=[]) is LaunchMode.DISABLED_STUB
    assert decide_launch_mode(in_effective_set=True, lock_entry=None, drifts=[]) is LaunchMode.LOCK_MISSING_STUB
    # No lock entry wins over drift: a server that is not locked is reported as lock-missing.
    assert decide_launch_mode(in_effective_set=True, lock_entry=None, drifts=[drift]) is LaunchMode.LOCK_MISSING_STUB
    assert decide_launch_mode(in_effective_set=True, lock_entry=entry, drifts=[drift]) is LaunchMode.DRIFT_LOCKED_STUB
    assert decide_launch_mode(in_effective_set=True, lock_entry=entry, drifts=[]) is LaunchMode.LIVE


@pytest.mark.parametrize(
    "mode, expected",
    [
        (LaunchMode.LIVE, True),
        (LaunchMode.DISABLED_STUB, False),
        (LaunchMode.LOCK_MISSING_STUB, False),
        (LaunchMode.DRIFT_LOCKED_STUB, False),
    ],
)
def test_only_live_mode_requires_an_upstream(mode: LaunchMode, expected: bool) -> None:
    assert requires_upstream(mode) is expected
