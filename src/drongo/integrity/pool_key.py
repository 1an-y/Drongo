"""Pure-function pool-key derivation and secret fingerprinting (SPEC-v0.3 §4.2).

The pool key is the anti-cross-authorization invariant for the v0.3 instance pool:
it binds the server identity, the exact launch configuration (L1), the resolved
secret values (via digest only), and the isolation dimension, so any change to any
of them splits the pool. Zero I/O; importable from anywhere that may import
`integrity`.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from drongo.config import SUPPORTED_ISOLATION_MODES
from drongo.integrity.canonical import canonicalize, sha256_digest

ISOLATION_PER_SESSION = "per-session"
ISOLATION_PER_WORKSPACE = "per-workspace"
ISOLATION_PER_PROFILE = "per-profile"
ISOLATION_SHARED = "shared"


def fingerprint_secrets(resolved: Mapping[str, str]) -> str:
    """Digest of the resolved secret values — proves value identity, leaks nothing.

    sha256 over the JCS bytes of the sorted [[key, sha256(value_utf8)]] list. An
    empty secrets map yields the digest of the empty list (a stable constant), so
    "no secrets" is itself a fingerprintable state.
    """
    entries: list[list[str]] = []
    for key in sorted(resolved):
        value_digest = hashlib.sha256(resolved[key].encode("utf-8")).hexdigest()
        entries.append([key, value_digest])
    return sha256_digest(canonicalize(entries))


def derive_pool_key(
    *,
    server_name: str,
    l1_launch_hash: str,
    secret_fingerprint_sha256: str,
    isolation: str,
    session_id: str | None = None,
    workspace_path: str | None = None,
    profile_name: str | None = None,
) -> str:
    """Derive the instance-pool key for one server under one isolation mode.

    The key is `sha256:<hex>` over the JCS payload
    `{server_name, l1_launch_hash, secret_fingerprint_sha256, isolation, dimension}`.
    A missing dimension value for the chosen isolation mode is a programming error
    (ValueError), never a silently global key.
    """
    if isolation not in SUPPORTED_ISOLATION_MODES:
        raise ValueError(
            f"Unknown isolation mode {isolation!r}; expected one of "
            f"{sorted(SUPPORTED_ISOLATION_MODES)}."
        )
    dimension: dict[str, Any]
    if isolation == ISOLATION_PER_SESSION:
        if session_id is None:
            raise ValueError("isolation 'per-session' requires a session_id.")
        dimension = {"session_id": session_id}
    elif isolation == ISOLATION_PER_WORKSPACE:
        if workspace_path is None:
            raise ValueError("isolation 'per-workspace' requires a workspace_path.")
        dimension = {"workspace_path": workspace_path}
    elif isolation == ISOLATION_PER_PROFILE:
        if profile_name is None:
            raise ValueError("isolation 'per-profile' requires a profile_name.")
        dimension = {"profile_name": profile_name}
    else:
        dimension = {}

    payload = {
        "server_name": server_name,
        "l1_launch_hash": l1_launch_hash,
        "secret_fingerprint_sha256": secret_fingerprint_sha256,
        "isolation": isolation,
        "dimension": dimension,
    }
    return sha256_digest(canonicalize(payload))
