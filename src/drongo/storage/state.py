"""Authoritative runtime state contract and the v0.1 in-memory StateStore.

Physically separate from the AuditSink: this module never imports it (and vice versa).
v0.1 keeps sessions in memory only; no approval tables or on-disk state exist yet.
"""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

INITIAL_STATE = "STARTING"
DRIFT_LOCKED_STATE = "DRIFT_LOCKED"
READY_STATE = "READY"
CLOSED_STATE = "CLOSED"

_VERIFICATION_OK = "ok"
_VERIFICATION_DRIFT = "drift"
_VERIFICATION_TIMEOUT = "timeout"
_VERIFICATION_ERROR = "error"

VERIFICATION_OUTCOMES: frozenset[str] = frozenset(
    {_VERIFICATION_OK, _VERIFICATION_DRIFT, _VERIFICATION_TIMEOUT, _VERIFICATION_ERROR}
)


@dataclass(slots=True)
class StateTransition:
    """One FSM transition of a session, as recorded by the StateStore."""

    from_state: str
    to_state: str
    reason: str
    at: str


@dataclass(slots=True)
class VerificationRecord:
    """Outcome of one integrity verification pass (initial or re-verification)."""

    trigger: str
    outcome: str
    detail: Mapping[str, Any]
    at: str


@dataclass(slots=True)
class SessionRecord:
    """Authoritative view of one proxy session's runtime state."""

    session_id: str
    server: str
    profile: str
    mode: str
    opened_at: str
    state: str = INITIAL_STATE
    integrity_verified: bool = False
    drift_reason: str | None = None
    transitions: list[StateTransition] = field(default_factory=list)
    verifications: list[VerificationRecord] = field(default_factory=list)


class StateStore(ABC):
    """Contract for authoritative runtime state (the audit stream never feeds into it)."""

    @abstractmethod
    def open_session(self, server: str, *, profile: str, mode: str) -> SessionRecord:
        """Register a new proxy session and return its record."""

    @abstractmethod
    def record_transition(
        self,
        session_id: str,
        transition: StateTransition,
        *,
        integrity_verified: bool,
    ) -> None:
        """Apply a state transition to the session's authoritative record."""

    @abstractmethod
    def record_verification(self, session_id: str, verification: VerificationRecord) -> None:
        """Append a verification outcome to the session's record."""

    @abstractmethod
    def get_session(self, session_id: str) -> SessionRecord | None:
        """Return the session record, or None when the id is unknown."""

    @abstractmethod
    def latest_session(self, server: str) -> SessionRecord | None:
        """Return the most recently opened session of a server, or None."""


class ApprovalLedger(ABC):
    """The CAS lifecycle of one-shot approvals and their prepared executions
    (SPEC-v0.2 §5). A capability interface: only a CAS-capable store (state.db)
    implements it, so the approval flow can fail closed when none is available."""

    @abstractmethod
    def record_approval(
        self,
        approval_id: str,
        *,
        session_id: str,
        server_name: str,
        tool_name: str,
        l3_tool_hash: str,
        args_jcs_sha256: str,
        args_preview_redacted: str,
        created_at: str,
        expires_at: str,
        exec_id: str | None = None,
        lease_eligible: bool = False,
        path_prefix_hash: str | None = None,
    ) -> None:
        """Insert a PENDING approval; with `exec_id`, the ledger's PREPARED record is
        created in the same transaction."""

    @abstractmethod
    def find_lease(
        self, *, session_id: str, server_name: str, tool_name: str, l3_tool_hash: str,
        path_hashes: tuple[str, ...],
    ) -> str | None:
        """Return a currently eligible lease ID."""

    @abstractmethod
    def invalidate_server_leases(self, server_name: str) -> None:
        """Revoke leases and invalidate grant candidates for a server."""

    @abstractmethod
    def decide_approval(
        self,
        approval_id: str,
        *,
        status: str,
        decided_by: str,
        decision_reason: str | None = None,
        decided_at: str | None = None,
    ) -> bool:
        """CAS `PENDING -> status` ({APPROVED, DENIED, EXPIRED, CANCELLED}); False when
        the approval is gone or no longer pending."""

    @abstractmethod
    def consume_approval(self, approval_id: str, *, consumed_at: str | None = None) -> bool:
        """CAS `APPROVED -> CONSUMED`; False when it was never approved or already used."""

    @abstractmethod
    def cancel_session_approvals(
        self,
        session_id: str,
        *,
        decision_reason: str,
        decided_by: str = "runtime",
        decided_at: str | None = None,
    ) -> int:
        """Cancel every PENDING and not-yet-dispatched APPROVED approval of one session."""

    @abstractmethod
    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        """The full approval row, or None."""

    @abstractmethod
    def fail_prepared_execution(
        self, exec_id: str, *, error_code: int | None = None, finished_at: str | None = None
    ) -> bool:
        """CAS `PREPARED -> FAILED` for an approval that was refused."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


class InMemoryStateStore(StateStore):
    """v0.1 StateStore: sessions live in process memory for the lifetime of the proxy."""

    def __init__(self) -> None:
        self._sessions: dict[str, SessionRecord] = {}
        self._latest_by_server: dict[str, str] = {}

    def open_session(self, server: str, *, profile: str, mode: str) -> SessionRecord:
        record = SessionRecord(
            session_id=uuid.uuid4().hex,
            server=server,
            profile=profile,
            mode=mode,
            opened_at=_utc_now(),
        )
        self._sessions[record.session_id] = record
        self._latest_by_server[server] = record.session_id
        return record

    def _require(self, session_id: str) -> SessionRecord:
        try:
            return self._sessions[session_id]
        except KeyError:
            raise KeyError(f"Unknown session id '{session_id}'.") from None

    def record_transition(
        self,
        session_id: str,
        transition: StateTransition,
        *,
        integrity_verified: bool,
    ) -> None:
        record = self._require(session_id)
        record.state = transition.to_state
        record.integrity_verified = integrity_verified
        if transition.to_state == DRIFT_LOCKED_STATE:
            record.drift_reason = transition.reason
        record.transitions.append(transition)

    def record_verification(self, session_id: str, verification: VerificationRecord) -> None:
        if verification.outcome not in VERIFICATION_OUTCOMES:
            raise ValueError(f"Unknown verification outcome '{verification.outcome}'.")
        self._require(session_id).verifications.append(verification)

    def get_session(self, session_id: str) -> SessionRecord | None:
        return self._sessions.get(session_id)

    def latest_session(self, server: str) -> SessionRecord | None:
        session_id = self._latest_by_server.get(server)
        return None if session_id is None else self._sessions[session_id]
