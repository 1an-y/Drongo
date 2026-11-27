"""SHA-256 helpers: raw bytes, whole files, and RFC 8785 (JCS) canonicalized entry values."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import rfc8785

from drongo.sync.errors import SyncValidationError

_CHUNK_BYTES = 1024 * 1024


def sha256_hex(data: bytes) -> str:
    """Hex digest of raw bytes (used for whole-file compare-and-swap checks)."""
    return hashlib.sha256(data).hexdigest()


def file_sha256_hex(path: Path) -> str:
    """Hex digest of a file's content, read in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def jcs_sha256(value: Any) -> str:
    """'sha256:<hex>' of the RFC 8785 canonical form of `value`.

    Canonicalization makes the digest independent of key order and whitespace, so the
    same entry hashes the same however the client file happens to be formatted.
    """
    try:
        canonical = rfc8785.dumps(value)
    except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
        raise SyncValidationError(f"Entry cannot be RFC 8785 canonicalized: {exc}") from exc
    return f"sha256:{hashlib.sha256(canonical).hexdigest()}"
