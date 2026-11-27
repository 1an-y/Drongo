"""ServerRuntimeState: the frozen v0.1 finite state machine of one upstream session.

    STARTING ──(initialized)──▶ VERIFYING_INITIAL ──(L3/L4 ok)──▶ READY
                                      │                            │ │
                                (drift/timeout)          (list_changed) │ (reverify ok
                                      ▼                            ▼ │  & !dirty)
                                 DRIFT_LOCKED ◀──(drift/timeout)──── REVERIFYING
                                      │
                                      └───────────(EOF/signal)──▶ CLOSED

DRIFT_LOCKED is terminal for the session: nothing but CLOSED follows it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class RuntimeState(str, Enum):
    """States of ServerRuntimeState (SPEC-v0.1.1 section 5.4)."""

    STARTING = "STARTING"
    VERIFYING_INITIAL = "VERIFYING_INITIAL"
    READY = "READY"
    REVERIFYING = "REVERIFYING"
    DRIFT_LOCKED = "DRIFT_LOCKED"
    CLOSED = "CLOSED"


VERIFYING_STATES: frozenset[RuntimeState] = frozenset(
    {RuntimeState.VERIFYING_INITIAL, RuntimeState.REVERIFYING}
)
# Tools cannot be called while the runtime is in any of these states.
NOT_READY_STATES: frozenset[RuntimeState] = frozenset(
    {RuntimeState.STARTING, RuntimeState.VERIFYING_INITIAL, RuntimeState.REVERIFYING}
)

_ALLOWED_TRANSITIONS: dict[RuntimeState, frozenset[RuntimeState]] = {
    RuntimeState.STARTING: frozenset({RuntimeState.VERIFYING_INITIAL, RuntimeState.CLOSED}),
    # VERIFYING_INITIAL -> REVERIFYING: a list_changed that arrived mid-verification.
    RuntimeState.VERIFYING_INITIAL: frozenset(
        {RuntimeState.READY, RuntimeState.REVERIFYING, RuntimeState.DRIFT_LOCKED, RuntimeState.CLOSED}
    ),
    # READY -> DRIFT_LOCKED: `strict` mode locks on list_changed without re-verifying.
    RuntimeState.READY: frozenset(
        {RuntimeState.REVERIFYING, RuntimeState.DRIFT_LOCKED, RuntimeState.CLOSED}
    ),
    RuntimeState.REVERIFYING: frozenset(
        {RuntimeState.READY, RuntimeState.DRIFT_LOCKED, RuntimeState.CLOSED}
    ),
    RuntimeState.DRIFT_LOCKED: frozenset({RuntimeState.CLOSED}),
    RuntimeState.CLOSED: frozenset(),
}


class InvalidTransitionError(RuntimeError):
    """Raised when code tries to move the FSM along an edge the spec does not define."""


@dataclass(slots=True)
class ServerRuntimeState:
    """Authoritative FSM state of one session; integrity_verified is only true in READY."""

    state: RuntimeState = RuntimeState.STARTING
    integrity_verified: bool = False
    reverify_dirty: bool = False
    drift_reason: str | None = None

    @property
    def is_verifying(self) -> bool:
        """True while an integrity verification is in flight (initial or re-verification)."""
        return self.state in VERIFYING_STATES

    @property
    def can_forward(self) -> bool:
        """State half of the forwarding invariant; the policy decision is checked after it."""
        return self.state is RuntimeState.READY and self.integrity_verified is True

    def transition(self, new_state: RuntimeState, reason: str) -> None:
        """Move to `new_state` if the spec defines that edge, else fail loudly."""
        if new_state not in _ALLOWED_TRANSITIONS[self.state]:
            raise InvalidTransitionError(
                f"Illegal runtime transition {self.state.value} -> {new_state.value} ({reason})"
            )
        self.state = new_state
        if new_state is RuntimeState.DRIFT_LOCKED:
            self.drift_reason = reason
        if new_state in (RuntimeState.REVERIFYING, RuntimeState.DRIFT_LOCKED, RuntimeState.CLOSED):
            self.integrity_verified = False
