"""RFC 8785 (JCS) canonicalization and SHA-256 digest helpers.

Single canonical form shared by L1 (launch config), L3 (complete tool objects) and
L4 (capabilities / tool manifest) so every hash in drongo.lock is byte-stable across
key order, whitespace, and platforms.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import rfc8785

from drongo.integrity.errors import UpstreamDataError

_SHA256_PREFIX = "sha256:"


def canonicalize(value: Any) -> bytes:
    """Serialize a JSON value to RFC 8785 JCS bytes (sorted keys, no whitespace, UTF-8)."""
    try:
        return rfc8785.dumps(value)
    except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
        raise UpstreamDataError(
            f"Value cannot be RFC 8785 (JCS) canonicalized: {exc}"
        ) from exc


def sha256_digest(data: bytes) -> str:
    """Return 'sha256:<hex>' for raw bytes."""
    return f"{_SHA256_PREFIX}{hashlib.sha256(data).hexdigest()}"


def jcs_sha256(value: Any) -> str:
    """RFC 8785 JCS-canonicalize a JSON value and return its 'sha256:<hex>' digest."""
    return sha256_digest(canonicalize(value))


def jcs_round_trip(value: Any) -> Any:
    """Return `value` as a normalized plain JSON value (JCS-serialized, then decoded)."""
    return json.loads(canonicalize(value))
