"""L1 cross-platform launch hash: the single source of truth for l1_launch_hash.

The payload only contains cross-platform, Git-syncable configuration: raw unexpanded
strings exactly as written in drongo.yaml. It MUST NOT contain resolved secret values
or host-specific absolute paths (those live in local-exec-pins.json, never here).
"""

from __future__ import annotations

from typing import Any

from drongo.config import ServerConfig
from drongo.integrity.canonical import jcs_sha256

L1_PAYLOAD_FIELDS: tuple[str, ...] = (
    "transport",
    "command",
    "args",
    "env_allowlist",
    "env",
    "secrets",
    "integrity",
)


def build_l1_launch_payload(server: ServerConfig) -> dict[str, Any]:
    """Build the cross-platform L1 payload: env KV + secret refs + integrity, zero secrets."""
    integrity_payload: dict[str, Any] = {
        "guarantee": server.integrity.guarantee,
        "package_manager": server.integrity.package_manager,
    }
    if server.integrity.oci_digest is not None:
        integrity_payload["oci_digest"] = server.integrity.oci_digest
    if server.integrity.binary_digests:
        integrity_payload["binary_digests"] = dict(
            sorted(server.integrity.binary_digests.items())
        )

    return {
        "transport": server.transport,
        "command": server.command,
        "args": list(server.args),
        "env_allowlist": sorted(server.env_allowlist),
        "env": dict(sorted(server.env.items())),
        "secrets": dict(sorted(server.secrets.items())),
        "integrity": integrity_payload,
    }


def compute_l1_launch_hash(server: ServerConfig) -> str:
    """Compute the canonical RFC 8785 (JCS) sha256:<hex> of the cross-platform L1 payload."""
    return jcs_sha256(build_l1_launch_payload(server))
