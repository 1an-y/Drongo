"""Configuration errors and standardized CLI exit codes."""

from __future__ import annotations

EXIT_OK = 0
EXIT_MISSING_LOCK = 1
EXIT_DRIFT = 2
EXIT_CONFIG_ERROR = 3
EXIT_PROBE_TIMEOUT = 4
EXIT_CONFLICT = 5
EXIT_UNTRUSTED_PROBE = 6


class ConfigError(Exception):
    """Raised when configuration decoding, validation, or trust resolution fails."""

    exit_code: int = EXIT_CONFIG_ERROR
