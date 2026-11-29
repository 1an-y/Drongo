"""Physically separated persistence: authoritative StateStore and 0600 JSONL AuditSink.

`audit` and `state` never import each other; `redact` is the shared masking helper used
before anything is written or shown. Besides key-based redaction it keeps, per process,
the secret values Drongo has seen, so that they can be masked in free text as well.
"""

from drongo.storage.audit import (
    OUTCOME_ALLOWED,
    OUTCOME_DENIED,
    OUTCOME_INFO,
    AuditSink,
    utc_now_iso,
)
from drongo.storage.redact import (
    REDACTED,
    is_sensitive_key,
    known_secret_values,
    redact,
    register_secret_values,
    register_secrets_in,
    reset_secret_values,
    scrub_text,
)
from drongo.storage.sqlite_state import (
    HEARTBEAT_INTERVAL_S,
    STATE_DB_FILENAME,
    ApprovalRaceLostError,
    EmergencyFrozenError,
    SQLiteWALStateStore,
    StateStoreError,
    SyncUsageError,
)
from drongo.storage.state import (
    ApprovalLedger,
    CLOSED_STATE,
    DRIFT_LOCKED_STATE,
    INITIAL_STATE,
    READY_STATE,
    InMemoryStateStore,
    SessionRecord,
    StateStore,
    StateTransition,
    VerificationRecord,
)

__all__ = [
    "ApprovalLedger",
    "AuditSink",
    "CLOSED_STATE",
    "DRIFT_LOCKED_STATE",
    "INITIAL_STATE",
    "InMemoryStateStore",
    "OUTCOME_ALLOWED",
    "OUTCOME_DENIED",
    "OUTCOME_INFO",
    "HEARTBEAT_INTERVAL_S",
    "REDACTED",
    "READY_STATE",
    "ApprovalRaceLostError",
    "EmergencyFrozenError",
    "SessionRecord",
    "SQLiteWALStateStore",
    "STATE_DB_FILENAME",
    "StateStore",
    "StateStoreError",
    "SyncUsageError",
    "StateTransition",
    "VerificationRecord",
    "is_sensitive_key",
    "known_secret_values",
    "redact",
    "register_secret_values",
    "register_secrets_in",
    "reset_secret_values",
    "scrub_text",
    "utc_now_iso",
]
