"""Upstream process spawning with env_allowlist scrubbing, independent process groups, and two-stage watchdog."""

from drongo.process.env import build_clean_env
from drongo.process.manager import (
    DEFAULT_TERM_GRACE_SECONDS,
    SUBPROCESS_STREAM_LIMIT,
    ManagedProcess,
    ProcessTimeoutError,
    run_with_watchdog,
    spawn_stdio_process,
)

__all__ = [
    "DEFAULT_TERM_GRACE_SECONDS",
    "ManagedProcess",
    "ProcessTimeoutError",
    "SUBPROCESS_STREAM_LIMIT",
    "build_clean_env",
    "run_with_watchdog",
    "spawn_stdio_process",
]
