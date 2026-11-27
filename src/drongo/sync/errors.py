"""Sync error types and the exit codes the CLI contract assigns to them (SPEC section 2)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from drongo.config.errors import EXIT_CONFLICT, EXIT_CONFIG_ERROR

#: Literal code reported when the compare-and-swap check fails (GT-10).
ERR_CONCURRENT_MODIFICATION = "ERR_CONCURRENT_MODIFICATION"


class SyncError(Exception):
    """Base class for every failure the sync engine reports; `exit_code` is what the CLI returns."""

    exit_code: int = EXIT_CONFIG_ERROR

    def __init__(self, message: str = "", *, drift: Mapping[str, Sequence[str]] | None = None) -> None:
        super().__init__(message)
        #: When a recovery needs the user's decision: per client, what differs between the
        #: file now and the backup of the original -- entry and key names, never values.
        self.drift: dict[str, list[str]] = {client: list(lines) for client, lines in (drift or {}).items()}


class SyncValidationError(SyncError):
    """Configuration, client file syntax or command arguments are invalid (Exit Code 3)."""


class SyncConflictError(SyncError):
    """The ownership matrix found a conflict that only the user can settle (Exit Code 5)."""

    exit_code = EXIT_CONFLICT


class SyncBlockedError(SyncError):
    """Nothing was done: a transaction is pending, the lock is held, or a write was rolled back (Exit 5)."""

    exit_code = EXIT_CONFLICT


class ConcurrentModificationError(SyncBlockedError):
    """The target file changed between the preflight read and the write (ERR_CONCURRENT_MODIFICATION)."""

    def __init__(self, path: Path, message: str | None = None) -> None:
        super().__init__(
            message
            or f"{ERR_CONCURRENT_MODIFICATION}: '{path}' was modified by another writer after it was read"
        )
        self.path = path
