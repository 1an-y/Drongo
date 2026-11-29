"""Uniform secret redaction applied before any record is persisted or displayed.

Two layers, both fail-closed:

* Key-based: the value under any sensitive key (`env`, `secrets`, `headers`,
  credential/token/password-like names) is replaced by "[REDACTED]", recursively, key
  names kept. This is what structured output (plan text and JSON, audit records) relies on.
* Value-based: secret *values* Drongo has seen -- in a client file, or in the environment a
  secret reference points at -- are masked wherever they turn up without their key: an
  exception message, a traceback, free text.

The value layer is registered per process and covers everything under `secrets`,
`headers` or a credential-like key, and `env` values whose variable name itself looks
like a credential. It does not cover an ordinary `env` value such as a home directory:
those still are masked by key, but must stay readable where they appear as paths.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

REDACTED = "[REDACTED]"

# Exact key names (lower-cased, dashes folded to underscores) whose values are never kept.
SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "env",
        "environ",
        "environment",
        "secrets",
        "headers",
        "authorization",
        "cookie",
        "cookies",
        "credentials",
        "password",
        "passwd",
        "token",
        "api_key",
        "apikey",
        "secret",
        "private_key",
    }
)

# Sub-word markers, so names like GITHUB_TOKEN or client_secret are sensitive too.
_SENSITIVE_KEY_PARTS: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "credential",
    "private_key",
    "authorization",
    "cookie",
)

# Values shorter than this, or these generic words, are too common to mask in free text.
_MIN_SECRET_LENGTH = 4
_GENERIC_VALUES: frozenset[str] = frozenset(
    {"true", "false", "yes", "no", "on", "off", "none", "null"}
)

_known_secret_values: set[str] = set()


def _normalize(key: object) -> str:
    return str(key).strip().lower().replace("-", "_")


def is_sensitive_key(key: object) -> bool:
    """True when the value stored under `key` must never be persisted in clear text."""
    normalized = _normalize(key)
    if normalized in SENSITIVE_KEY_NAMES:
        return True
    return any(part in normalized for part in _SENSITIVE_KEY_PARTS)


def _is_credential_like(key: object) -> bool:
    """True for keys that name a credential itself (not a container of mixed variables)."""
    return any(part in _normalize(key) for part in _SENSITIVE_KEY_PARTS)


def register_secret_values(values: Iterable[object]) -> None:
    """Remember secret values, so that they are masked where their key is not in sight."""
    for value in values:
        if (
            isinstance(value, str)
            and len(value) >= _MIN_SECRET_LENGTH
            and value.strip().lower() not in _GENERIC_VALUES
        ):
            _known_secret_values.add(value)


def _register_whole(value: Any) -> None:
    """Everything below a credential is a credential."""
    if isinstance(value, Mapping):
        for item in value.values():
            _register_whole(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _register_whole(item)
    else:
        register_secret_values([value])


def register_secrets_in(value: Any, *, all_env: bool = False) -> None:
    """Remember the secrets in a plain structure: a client file's entries, a server definition."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            # "headers" holds credentials under any name; "env" is a container whose
            # variables are judged one by one, by their own names.
            normalized = _normalize(key)
            if normalized in {"headers", "secrets"} or _is_credential_like(key) or (
                all_env and normalized in {"env", "environ", "environment"}
            ):
                _register_whole(item)
            else:
                register_secrets_in(item, all_env=all_env)
    elif isinstance(value, (list, tuple)):
        for item in value:
            register_secrets_in(item, all_env=all_env)


def known_secret_values() -> frozenset[str]:
    return frozenset(_known_secret_values)


def reset_secret_values() -> None:
    """Forget every registered value (each command starts from a clean set)."""
    _known_secret_values.clear()


def scrub_text(text: str) -> str:
    """Mask every known secret value inside free text, the longest first, so that a value
    which contains another one is removed as a whole."""
    for value in sorted(_known_secret_values, key=len, reverse=True):
        if value in text:
            text = text.replace(value, REDACTED)
    return text


def redact(value: Any, *, scrub_keys: bool = False) -> Any:
    """Return a copy of `value` with every value under a sensitive key replaced, and
    every known secret value masked inside strings."""
    if isinstance(value, Mapping):
        return {
            (scrub_text(key) if scrub_keys and isinstance(key, str) else key): (
                _redact_sensitive_value(item, scrub_keys=scrub_keys)
                if is_sensitive_key(key) else redact(item, scrub_keys=scrub_keys)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item, scrub_keys=scrub_keys) for item in value]
    if isinstance(value, str):
        return scrub_text(value)
    return value


def _redact_sensitive_value(value: Any, *, scrub_keys: bool = False) -> Any:
    """Redact the value of a sensitive key, keeping nested key names for debuggability."""
    if isinstance(value, Mapping):
        return {(scrub_text(key) if scrub_keys and isinstance(key, str) else key): REDACTED for key in value}
    if isinstance(value, (list, tuple)):
        return [REDACTED for _ in value]
    return REDACTED
