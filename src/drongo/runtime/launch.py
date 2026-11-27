"""Pre-launch decision for `drongo wrap`: which mode serves the client, and is the
upstream allowed to start at all. Pure: the caller feeds in already-computed facts."""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum

from drongo.integrity import LayerDrift, LockEntry


class LaunchMode(str, Enum):
    """How a wrap session serves its client."""

    LIVE = "live"  # upstream is started and verified (VERIFYING_INITIAL -> READY)
    # Server excluded from S_eff: zero-tool stub, upstream is never started.
    DISABLED_STUB = "disabled_stub"
    # No lock entry for the server: restricted stub answering -32001, upstream never started.
    LOCK_MISSING_STUB = "lock_missing_stub"
    # Offline L1/L2/local-exec drift or missing pin: session starts DRIFT_LOCKED, upstream never started.
    DRIFT_LOCKED_STUB = "drift_locked_stub"


def decide_launch_mode(
    *,
    in_effective_set: bool,
    lock_entry: LockEntry | None,
    drifts: Sequence[LayerDrift],
) -> LaunchMode:
    """Apply the offline gate in spec order; only a clean, locked, pinned server goes LIVE."""
    if not in_effective_set:
        return LaunchMode.DISABLED_STUB
    if lock_entry is None:
        return LaunchMode.LOCK_MISSING_STUB
    if drifts:
        return LaunchMode.DRIFT_LOCKED_STUB
    return LaunchMode.LIVE


def requires_upstream(mode: LaunchMode) -> bool:
    """True only for LIVE; every stub mode must keep the upstream process count at zero."""
    return mode is LaunchMode.LIVE
