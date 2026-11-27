"""Client synchronisation: adapters for Codex, Claude Code and VS Code, the ownership
matrix, the compensating transaction journal, and the engine that plans and applies a sync.

The module is the control plane's third layer. It reads and patches client configuration
files and never launches anything: it imports neither `runtime`, `transport` nor `process`.
"""

from drongo.sync.adapters import (
    ClaudeCodeAdapter,
    ClientAdapter,
    CodexTomlAdapter,
    VscodeMcpJsonAdapter,
    make_adapter,
)
from drongo.sync.engine import ClientPlan, PlannedAction, SyncEngine, SyncOutcome, SyncPlan
from drongo.sync.errors import (
    ERR_CONCURRENT_MODIFICATION,
    ConcurrentModificationError,
    SyncBlockedError,
    SyncConflictError,
    SyncError,
    SyncValidationError,
)
from drongo.sync.journal import (
    ABANDONED,
    APPLYING,
    COMMITTED,
    PREPARING,
    RECOVERY_REQUIRED,
    ROLLING_BACK,
    ROLLED_BACK,
    Journal,
    Transaction,
)
from drongo.sync.matrix import ActionKind, SyncFlags

__all__ = [
    "ABANDONED",
    "APPLYING",
    "ActionKind",
    "ClaudeCodeAdapter",
    "ClientAdapter",
    "ClientPlan",
    "COMMITTED",
    "CodexTomlAdapter",
    "ConcurrentModificationError",
    "ERR_CONCURRENT_MODIFICATION",
    "Journal",
    "PREPARING",
    "PlannedAction",
    "RECOVERY_REQUIRED",
    "ROLLING_BACK",
    "ROLLED_BACK",
    "SyncBlockedError",
    "SyncConflictError",
    "SyncEngine",
    "SyncError",
    "SyncFlags",
    "SyncOutcome",
    "SyncPlan",
    "SyncValidationError",
    "Transaction",
    "VscodeMcpJsonAdapter",
    "make_adapter",
]
