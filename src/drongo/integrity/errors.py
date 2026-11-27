"""Integrity engine errors and their standardized CLI exit codes."""

from __future__ import annotations

from drongo.config.errors import (
    EXIT_CONFIG_ERROR,
    EXIT_DRIFT,
    EXIT_MISSING_LOCK,
    EXIT_PROBE_TIMEOUT,
    EXIT_UNTRUSTED_PROBE,
)


class IntegrityError(Exception):
    """Base class for lockfile, probe, and trust-gate failures; carries a CLI exit code."""

    exit_code: int = EXIT_PROBE_TIMEOUT


class LockMissingError(IntegrityError):
    """drongo.lock does not exist (Exit Code 1)."""

    exit_code = EXIT_MISSING_LOCK


class LockFileError(IntegrityError):
    """drongo.lock exists but is malformed or uses an unsupported schema."""

    exit_code = EXIT_CONFIG_ERROR


class PaginationLimitError(IntegrityError):
    """tools/list pagination exceeded the hard max_pages cap (circuit breaker, Exit Code 4)."""


class UpstreamDataError(IntegrityError):
    """Upstream returned a value that cannot be canonicalized or a malformed payload."""


class LocalExecError(IntegrityError):
    """The local executable behind a command could not be resolved, read, or hashed."""

    exit_code = EXIT_CONFIG_ERROR


class LocalExecDriftError(IntegrityError):
    """The local executable behind a pinned command no longer matches its pin (Exit Code 2)."""

    exit_code = EXIT_DRIFT


class UntrustedProbeError(IntegrityError):
    """Online probing was refused because the launch config is not trusted (Exit Code 6)."""

    exit_code = EXIT_UNTRUSTED_PROBE
